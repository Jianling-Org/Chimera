# src/riscv/extensions/rvv/backends/scalar/handlers/arithmetic.py
"""
RVV 算术指令翻译模块

将 RVV 向量算术指令翻译为标量 RISC-V 汇编代码

翻译策略:
- 使用 CSR 中存储的 vl 进行循环控制 (动态读取)
- 通过 `TempRegisterAllocator` 为高风险 handler 动态选择临时寄存器
- 内存操作通过 allocator 获取偏移量
- 配合 emitter 的块级 save/restore，避免污染原程序上下文
"""

from collections.abc import Callable
from typing import List

from riscv.extensions.rvv.instruction import uses_explicit_v0_mask
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.extensions.rvv.runtime.layout import CSR_OFFSETS
from riscv.extensions.rvv.translation.contracts import InstructionValidationError
from riscv.frontend.literals import parse_integer_literal
from riscv.registers import normalize_fpr_name

from riscv.extensions.rvv.backends.scalar.support import (
    _STORE,
    _emit_copy_loop,
    _emit_element_shift,
    _emit_forward_loop,
    _emit_lane_loop,
    _integer_immediate,
    _lane_addresses,
    _load_state,
    _parse_vector_register_number,
    _maybe_emit_mask_skip_guard,
    _validate_vector_groups,
)


# ============================================================================
# 辅助函数
# ============================================================================

# 支持的 SEW 值 (仅浮点操作)
SUPPORTED_FLOAT_SEW = {32, 64}


def _validate_sew(sew: int) -> None:
    """验证 SEW 值是否有效"""
    if sew not in SUPPORTED_FLOAT_SEW:
        raise ValueError(
            f"浮点操作不支持 SEW={sew} (支持: {SUPPORTED_FLOAT_SEW})"
        )


def _get_float_instr(suffix: str, sew: int) -> str:
    """
    根据 SEW 返回正确的浮点指令

    :param suffix: 指令后缀 (load/store/madd)
    :param sew: Standard Element Width (32 or 64)
    :return: 指令助记符
    :raises ValueError: 不支持的 SEW
    """
    _validate_sew(sew)

    if sew == 32:
        instr_map = {
            'load': 'flw',
            'store': 'fsw',
            'madd': 'fmadd.s',
            'msub': 'fmsub.s',
            'nmsub': 'fnmsub.s',
            'add': 'fadd.s',
            'mul': 'fmul.s',
            'sub': 'fsub.s',
            'div': 'fdiv.s',
            'sqrt': 'fsqrt.s',
            'sgnjn': 'fsgnjn.s',
            'sgnjx': 'fsgnjx.s',
            'min': 'fmin.s',
            'max': 'fmax.s',
        }
    else:  # sew == 64
        instr_map = {
            'load': 'fld',
            'store': 'fsd',
            'madd': 'fmadd.d',
            'msub': 'fmsub.d',
            'nmsub': 'fnmsub.d',
            'add': 'fadd.d',
            'mul': 'fmul.d',
            'sub': 'fsub.d',
            'div': 'fdiv.d',
            'sqrt': 'fsqrt.d',
            'sgnjn': 'fsgnjn.d',
            'sgnjx': 'fsgnjx.d',
            'min': 'fmin.d',
            'max': 'fmax.d',
        }
    return instr_map[suffix]




def _emit_load_vl_from_csr(
    lines: List[str],
    vl_reg: str,
    addr_reg: str,
) -> None:
    """从 CSR 加载 ``vl``；调用方必须显式传入已分配寄存器。"""
    vl_offset = CSR_OFFSETS['vl']
    lines.append(f"    li      {addr_reg}, {vl_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    ld      {vl_reg}, 0({addr_reg})  # {vl_reg} = vl (from CSR)")


def _emit_float_lane_loop(
    context,
    remaining: str,
    pointer: str,
    size: int,
    emit_lane: Callable[[int], list[str]],
) -> list[str]:
    return _emit_lane_loop(
        context, remaining, ((pointer, size),), lambda lane: emit_lane(lane * size)
    )


# ============================================================================
# 整数操作辅助函数
# ============================================================================

# 支持的 SEW 值 (整数操作)
SUPPORTED_INT_SEW = {8, 16, 32, 64}


def _get_int_instr(sew: int, kind: str) -> str:
    """
    根据 SEW 返回整数指令

    :param sew: 元素宽度 (8/16/32/64)
    :param kind: 'load', 'store', 'add', 'sub', 'mul'
    :return: 指令助记符
    """
    SUPPORTED_INT_SEW = {8, 16, 32, 64}
    if sew not in SUPPORTED_INT_SEW:
        raise ValueError(f"不支持的 SEW 值: {sew}")

    if kind == 'load':
        return {8: 'lb', 16: 'lh', 32: 'lw', 64: 'ld'}[sew]
    elif kind == 'store':
        return {8: 'sb', 16: 'sh', 32: 'sw', 64: 'sd'}[sew]
    elif kind == 'add':
        # 对于 32 位操作，使用 addw (32位加法，结果符号扩展到 64 位)
        return {8: 'add', 16: 'add', 32: 'addw', 64: 'add'}[sew]
    else:
        raise ValueError(f"不支持的指令类型: {kind}")


# ============================================================================
# vfmacc.vf 指令翻译
# ============================================================================

def _build_vfmacc_vf_lines(context) -> list[str]:
    """
    翻译 vfmacc.vf 指令 (向量-浮点乘加)

    格式: vfmacc.vf vd, rs1, vs2, vm
    语义: vd[i] = +(rs1 * vs2[i]) + vd[i]

    翻译为标量循环:
        for i in range(vl):  # vl 从 CSR 动态读取
            ft0 = load(vs2[i])
            ft1 = load(vd[i])
            ft1 = fmadd.d(ft0, rs1, ft1)
            store(vd[i], ft1)
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    # 解析操作数: vd, rs1, vs2
    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]   # 目标向量寄存器 (如 v8)
    rs1 = operands[1]  # 标量浮点寄存器 (如 fa0)
    vs2 = operands[2]  # 源向量寄存器 (如 v16)

    # 使用 TempRegisterAllocator 动态分配所有临时寄存器，
    # 避免与指令操作数中的标量寄存器冲突。
    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    source_value_fpr = temps.alloc_fpr()
    accum_value_fpr = temps.alloc_fpr()

    # 获取内存偏移量
    vd_offset = allocator.get_offset(vd)
    vs2_offset = allocator.get_offset(vs2)

    # 获取元素大小
    element_size = state.sew // 8

    # 获取浮点指令 (根据 SEW)
    load_instr = _get_float_instr('load', state.sew)
    store_instr = _get_float_instr('store', state.sew)
    madd_instr = _get_float_instr('madd', state.sew)

    # 生成注释头
    lines.append(f"# vfmacc.vf {vd}, {rs1}, {vs2}")
    lines.append(f"# Semantic: {vd}[i] += {rs1} * {vs2}[i]")
    lines.append(f"# SEW = {state.sew}-bit, vl 从 CSR 动态读取")
    lines.append("")

    # ========== 从 CSR 加载 vl ==========
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)
    lines.append("")

    # ========== 循环体 ==========
    loop_label = new_label("vfmacc")
    lines.append(f"{loop_label}:                         # 循环入口")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end    # 如果 vl == 0，退出循环")
    lines.append("")

    # 计算当前元素偏移: (vl_reg - 1) * element_size
    lines.append("    # 计算元素索引和偏移")
    lines.append(f"    addi    {element_offset_reg}, {vl_reg}, -1          # {element_offset_reg} = i = vl - 1")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines,
        insn=insn,
        new_label=new_label,
        element_index_reg=element_offset_reg,
        mask_chunk_reg=addr_reg,
        shift_reg=csr_addr_reg,
        label_prefix="vfmacc_vf_mask_skip",
    )
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    # 加载 vs2[i] 到临时浮点寄存器
    lines.append("")
    lines.append(f"    # 加载 {vs2}[i] 到 {source_value_fpr}")
    lines.append(f"    li      {csr_addr_reg}, {vs2_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {load_instr:<7} {source_value_fpr}, 0({addr_reg})")

    # 加载 vd[i] 到累加寄存器
    lines.append("")
    lines.append(f"    # 加载 {vd}[i] 到 {accum_value_fpr}")
    lines.append(f"    li      {csr_addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {load_instr:<7} {accum_value_fpr}, 0({addr_reg})")

    # 执行 fmadd：目标寄存器继续复用累加值寄存器。
    lines.append("")
    lines.append(f"    # {madd_instr}: {accum_value_fpr} = {source_value_fpr} * {rs1} + {accum_value_fpr}")
    lines.append(
        f"    {madd_instr:<7} {accum_value_fpr}, {source_value_fpr}, {rs1}, {accum_value_fpr}"
        f"  # {accum_value_fpr} = {source_value_fpr} * {rs1} + {accum_value_fpr}"
    )

    # 存储结果回 vd[i]
    lines.append("")
    lines.append(f"    # 存储 {vd}[i]")
    lines.append(f"    li      {csr_addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {store_instr:<7} {accum_value_fpr}, 0({addr_reg})")

    # 更新循环计数器
    lines.append("")
    lines.append("    # 更新循环计数器")
    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1          # {vl_reg}--")
    lines.append(f"    j       {loop_label}        # 继续循环")
    lines.append("")

    # ========== 循环结束 ==========
    lines.append(f"{loop_label}_end:")

    return lines


def _build_vfnmsac_vf_lines(context) -> list[str]:
    """
    翻译 `vfnmsac.vf` 指令 (向量-标量浮点 negative multiply-subtract-accumulate)。

    格式: `vfnmsac.vf vd, rs1, vs2, vm`
    语义: `vd[i] = -(rs1 * vs2[i]) + vd[i]`

    这里参考 QEMU `fnmsac32/fnmsac64` 的语义：
    - 负号只作用在乘积上；
    - 再与原先的 `vd[i]` 做加法；
    - 因此与标量 FPU 的 `fnmsub.s/d` 精确对应。
    :return: 生成的标量汇编代码
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    rs1 = operands[1]
    vs2 = operands[2]

    # `vfnmsac.vf` 与 `vfmacc.vf` 一样，风险点在于 `rs1` 可能本身就是 `ft*`。
    # 因此这里统一动态分配 GPR/FPR temp：对当前常见
    # form 仍稳定选中 t0-t4，但寄存器破坏集会由分配器直接
    # 写入 LoweringResult，不再需要 emitter 反解析汇编文本。
    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    mask_shift_reg = temps.alloc_gpr()
    source_value_fpr = temps.alloc_fpr()
    accum_value_fpr = temps.alloc_fpr()

    vd_offset = allocator.get_offset(vd)
    vs2_offset = allocator.get_offset(vs2)

    element_size = state.sew // 8
    load_instr = _get_float_instr('load', state.sew)
    store_instr = _get_float_instr('store', state.sew)
    nmsub_instr = _get_float_instr('nmsub', state.sew)

    lines.append(f"# vfnmsac.vf {vd}, {rs1}, {vs2}")
    lines.append(f"# Semantic: {vd}[i] = -({rs1} * {vs2}[i]) + {vd}[i]")
    lines.append(f"# SEW = {state.sew}-bit, vl 从 CSR 动态读取")
    lines.append("")

    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)
    lines.append("")

    loop_label = new_label("vfnmsac_vf")
    lines.append(f"{loop_label}:                         # 循环入口")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end    # 如果 vl == 0，退出循环")
    lines.append("")

    lines.append("    # 计算元素索引和偏移")
    lines.append(
        f"    addi    {element_offset_reg}, {vl_reg}, -1          "
        f"# {element_offset_reg} = i = {vl_reg} - 1"
    )
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines,
        insn=insn,
        new_label=new_label,
        element_index_reg=element_offset_reg,
        mask_chunk_reg=addr_reg,
        shift_reg=mask_shift_reg,
        label_prefix="vfnmsac_vf_mask_skip",
    )
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    lines.append("")
    lines.append(f"    # 加载 {vs2}[i] 到 {source_value_fpr}")
    lines.append(f"    li      {mask_shift_reg}, {vs2_offset}")
    lines.append(f"    add     {addr_reg}, t6, {mask_shift_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {load_instr:<7} {source_value_fpr}, 0({addr_reg})")

    lines.append("")
    lines.append(f"    # 加载 {vd}[i] 到 {accum_value_fpr}")
    lines.append(f"    li      {mask_shift_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {mask_shift_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {load_instr:<7} {accum_value_fpr}, 0({addr_reg})")

    lines.append("")
    lines.append(
        f"    # {nmsub_instr}: {accum_value_fpr} = -({rs1} * {source_value_fpr}) + {accum_value_fpr}"
    )
    lines.append(
        f"    {nmsub_instr:<7} {accum_value_fpr}, {source_value_fpr}, {rs1}, {accum_value_fpr}"
    )

    lines.append("")
    lines.append(f"    # 写回 {vd}[i]")
    lines.append(f"    li      {mask_shift_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {mask_shift_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {store_instr:<7} {accum_value_fpr}, 0({addr_reg})")

    lines.append("")
    lines.append("    # 更新循环计数器")
    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")
    lines.append("")
    lines.append(f"{loop_label}_end:")

    return lines


def _build_vfmsac_vf_lines(context) -> list[str]:
    vd, rs1, vs2 = context.instruction.operands[:3]
    scalar = normalize_fpr_name(rs1)
    if scalar is None:
        raise ValueError(f"Expected a floating-point register, got {rs1}")

    sew = context.state.sew
    size = sew // 8
    dst, src = (context.layout.get_offset(reg) for reg in (vd, vs2))
    # With a midpoint base, both register slots fit in signed 12-bit offsets.
    base = 2048 if abs(dst - src) > 2047 else min(dst, src)
    load = _get_float_instr("load", sew)
    store = _get_float_instr("store", sew)
    fmsub = _get_float_instr("msub", sew)
    temps = context.temp_register_allocator
    remaining, pointer = temps.alloc_gpr(), temps.alloc_gpr()
    result = temps.alloc_fpr()
    value = temps.alloc_fpr() if src != dst else result

    def emit_lane(offset: int) -> list[str]:
        dst_addr = f"{dst - base + offset}({pointer})"
        src_addr = f"{src - base + offset}({pointer})"
        loads = [f"    {load:<7} {result}, {dst_addr}"]
        if src != dst:
            loads.append(f"    {load:<7} {value}, {src_addr}")
        return [
            *loads,
            f"    {fmsub:<7} {result}, {scalar}, {value}, {result}",
            f"    {store:<7} {result}, {dst_addr}",
        ]

    done = context.new_label("vfmsac_vf_done")
    lines: list[str] = []
    _emit_load_vl_from_csr(lines, remaining, remaining)
    lines.append(f"    beqz    {remaining}, {done}")
    lines.extend(StateAccessEmitter.emit_address(pointer, "t6", base).splitlines())
    lines.extend(_emit_float_lane_loop(context, remaining, pointer, size, emit_lane))
    lines.append(f"{done}:")
    return lines


# ============================================================================
# vadd.vv 指令翻译 (整数向量加法)
# ============================================================================

def _build_vadd_vv_lines(context) -> list[str]:
    """
    翻译 vadd.vv 指令 (整数向量-向量加法)

    格式: vadd.vv vd, vs1, vs2, vm
    语义: vd[i] = vs1[i] + vs2[i]

    翻译为标量循环:
        for i in range(vl):  # vl 从 CSR 动态读取
            t4 = load vs1[i]
            t5 = load vs2[i]
            t4 = add t4, t5
            store vd[i] = t4
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    # 解析操作数: vd, vs1, vs2
    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]    # 目标向量寄存器
    vs1 = operands[1]  # 源向量寄存器 1
    vs2 = operands[2]  # 源向量寄存器 2

    # 获取偏移量
    vd_offset = allocator.get_offset(vd)
    vs1_offset = allocator.get_offset(vs1)
    vs2_offset = allocator.get_offset(vs2)

    # 获取元素大小和指令
    sew = state.sew
    element_size = sew // 8
    load_instr = _get_int_instr(sew, 'load')
    store_instr = _get_int_instr(sew, 'store')
    add_instr = _get_int_instr(sew, 'add')

    # `vadd.vv` 虽然只有向量操作数，不会直接与标量语义寄存器冲突，
    # 但这里仍统一迁到 temp allocator，保持所有已支持 handler 的风格一致。
    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    lhs_value_reg = temps.alloc_gpr()
    rhs_value_reg = temps.alloc_gpr()

    # 生成注释头 (简洁风格)
    lines.append(f"    # {insn.opcode}: {vd} = {vs1} + {vs2}翻译开始")

    # 从 CSR 加载 vl
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)

    # 循环体
    loop_label = new_label("vadd_vv")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")

    # 计算元素偏移
    lines.append(f"    addi    {element_offset_reg}, {vl_reg}, -1")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines,
        insn=insn,
        new_label=new_label,
        element_index_reg=element_offset_reg,
        mask_chunk_reg=addr_reg,
        shift_reg=csr_addr_reg,
        label_prefix="vadd_vv_mask_skip",
    )
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    # 加载 vs2[i]
    lines.append(f"    li      {csr_addr_reg}, {vs2_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {load_instr:<7} {rhs_value_reg}, 0({addr_reg})")

    # 加载 vs1[i]
    lines.append(f"    li      {csr_addr_reg}, {vs1_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {load_instr:<7} {lhs_value_reg}, 0({addr_reg})")

    # 执行加法
    lines.append(f"    {add_instr:<7} {lhs_value_reg}, {lhs_value_reg}, {rhs_value_reg}")

    # 存储结果
    lines.append(f"    li      {csr_addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {store_instr:<7} {lhs_value_reg}, 0({addr_reg})")

    # 更新循环计数器
    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")

    # 循环结束
    lines.append(f"{loop_label}_end:")

    return lines


# ============================================================================
# Floating-point elementwise operations
# ============================================================================

# Indices select inputs in scalar instruction order, including the old vd
# as the addend of vfmacc or the second multiplicand of vfmadd.
_FLOAT_ELEMENTWISE = {
    "vfmul.vf": ("mul", (1, 2)),
    "vfmul.vv": ("mul", (1, 2)),
    "vfadd.vv": ("add", (1, 2)),
    "vfadd.vf": ("add", (1, 2)),
    "vfsub.vv": ("sub", (1, 2)),
    "vfsub.vf": ("sub", (1, 2)),
    "vfdiv.vv": ("div", (1, 2)),
    "vfneg.v": ("sgnjn", (1, 1)),
    "vfabs.v": ("sgnjx", (1, 1)),
    "vfmin.vv": ("min", (1, 2)),
    "vfmax.vv": ("max", (1, 2)),
    "vfmacc.vv": ("madd", (1, 2, 0)),
    "vfmadd.vv": ("madd", (1, 0, 2)),
    "vfmadd.vf": ("madd", (1, 0, 2)),
    "vfmsac.vv": ("msub", (1, 2, 0)),
}


def _build_float_elementwise_lines(context) -> list[str]:
    """Lower floating-point lanes through one advancing simulated-state pointer."""
    insn, state = context.instruction, context.state
    vd = insn.operands[0]
    operation, indices = _FLOAT_ELEMENTWISE[insn.opcode]
    scalar_index = (
        1 if insn.opcode == "vfmadd.vf" else 2 if insn.opcode.endswith(".vf") else None
    )
    sources = tuple(insn.operands[index] for index in indices if index != scalar_index)
    scalar = None
    if scalar_index is not None:
        scalar = normalize_fpr_name(insn.operands[scalar_index])
        if scalar is None:
            raise ValueError(f"Expected a floating-point register, got {insn.operands[scalar_index]}")

    size = state.sew // 8
    load = _get_float_instr("load", state.sew)
    store = _get_float_instr("store", state.sew)
    opcode = _get_float_instr(operation, state.sew)
    temps = context.temp_register_allocator
    remaining = temps.alloc_gpr()
    setup, steps, address = _lane_addresses(context, tuple((reg, size) for reg in (vd, *sources)))
    values = {reg: temps.alloc_fpr() for reg in dict.fromkeys(sources)}
    result = values.get(vd, values[sources[0]])
    fp_operands = ", ".join(
        scalar if index == scalar_index else values[insn.operands[index]] for index in indices
    )

    def emit_lane(lane: int) -> list[str]:
        return [
            *(f"    {load:<7} {value}, {address(reg, size, lane)}"
              for reg, value in values.items()),
            f"    {opcode:<7} {result}, {fp_operands}",
            f"    {store:<7} {result}, {address(vd, size, lane)}",
        ]

    done = context.new_label(f"{insn.opcode.replace('.', '_')}_done")
    lines = [f"    # {insn.op_str}"]
    _emit_load_vl_from_csr(lines, remaining, remaining)
    lines.append(f"    beqz    {remaining}, {done}")
    lines.extend(setup)
    lines.extend(_emit_lane_loop(context, remaining, steps, emit_lane))
    lines.append(f"{done}:")
    return lines


# ============================================================================
# vfwmacc.vv 指令翻译
# ============================================================================

def _build_vfwmacc_vv_lines(context) -> list[str]:
    """
    翻译 vfwmacc.vv 指令 (widening 向量-向量浮点乘加)

    格式: vfwmacc.vv vd, vs1, vs2, vm
    语义: vd[i] = vd[i] + widen(vs1[i]) * widen(vs2[i])

    参考 QEMU `fwmacc32()` / `trans_vfwmacc_vv()` 的核心语义：
        vd[i] = float64_muladd(float32_to_float64(vs1[i]),
                               float32_to_float64(vs2[i]),
                               vd[i])

    当前项目中的实现范围：
    - 支持 OpenBLAS `sdot_k` 所需的 `e32 -> e64` widening 路径；
    - 即：源元素宽度为 32-bit，目标累加寄存器元素宽度为 64-bit；
    - 这与当前 `sdot_k` 中的 `vsetvli ..., e32, m4` + `vfwmacc.vv v16, v8, v4`
      使用方式一致。

    翻译策略：
    1. 从 CSR 读取 `vl`，逐元素循环；
    2. 使用 `flw` 读取 32-bit 源元素；
    3. 使用 `fcvt.d.s` 将两个源元素都提升为 double；
    4. 使用 `fld` 读取 64-bit 累加目的元素；
    5. 使用 `fmadd.d` 完成 widening 乘加；
    6. 使用 `fsd` 写回 widened 目标元素。

    说明：
    - 源向量元素步长是 4 字节；
    - 目标向量元素步长是 8 字节；
    - 尽管 widened 目标在 RVV 语义上会占用更大的寄存器组，
      但在本项目的 `simulated_cpu_state` 线性布局中，
      使用 `vd_offset + i * 8` 自然就会跨越到后续物理向量寄存器区域，
      因此无需额外处理寄存器组边界。
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []
    operands = insn.operands

    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    # 当前实现只覆盖 OpenBLAS `sdot_k` 的核心需求：float32 源 -> float64 累加。
    if state.sew != 32:
        raise ValueError(
            f"vfwmacc.vv 当前仅支持源 SEW=32 的 widening 路径，实际为 SEW={state.sew}"
        )

    vd = operands[0]   # widened 目标向量寄存器（按 64-bit 元素读写）
    vs1 = operands[1]  # 32-bit 源向量寄存器 1
    vs2 = operands[2]  # 32-bit 源向量寄存器 2

    vd_offset = allocator.get_offset(vd)
    vs1_offset = allocator.get_offset(vs1)
    vs2_offset = allocator.get_offset(vs2)

    src_element_size = state.sew // 8          # 4 bytes
    dst_sew = state.sew * 2                    # 64 bits
    dst_element_size = dst_sew // 8            # 8 bytes

    src_load_instr = _get_float_instr('load', state.sew)
    dst_load_instr = _get_float_instr('load', dst_sew)
    dst_store_instr = _get_float_instr('store', dst_sew)

    # widening 版本同时需要两套索引偏移，但因为这里只有向量操作数，
    # 所有 GPR/FPR temp 都可以安全地从 allocator 统一分配。
    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    src_offset_reg = temps.alloc_gpr()
    dst_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    source_rhs_fpr = temps.alloc_fpr()
    source_lhs_fpr = temps.alloc_fpr()
    accum_value_fpr = temps.alloc_fpr()

    lines.append(f"# vfwmacc.vv {vd}, {vs1}, {vs2}")
    lines.append(f"# Semantic: {vd}[i] += widen({vs1}[i]) * widen({vs2}[i])")
    lines.append("# 源元素使用 float32 读取并提升到 float64，目标元素按 float64 累加")
    lines.append("")

    # 从 CSR 中读取运行时 vl，保持与其他向量翻译路径一致。
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)
    lines.append("")

    loop_label = new_label("vfwmacc_vv")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")
    lines.append("")

    # 同一个逻辑元素索引 i，会对应两种不同的字节步长：
    # - 源向量：4 字节
    # - 目的向量：8 字节
    lines.append("    # 分别计算源向量和 widened 目标向量的元素偏移")
    lines.append(f"    addi    {src_offset_reg}, {vl_reg}, -1")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines,
        insn=insn,
        new_label=new_label,
        element_index_reg=src_offset_reg,
        mask_chunk_reg=addr_reg,
        shift_reg=csr_addr_reg,
        label_prefix="vfwmacc_vv_mask_skip",
    )
    _emit_element_shift(lines, src_element_size, shift_reg=src_offset_reg)
    lines.append(f"    addi    {dst_offset_reg}, {vl_reg}, -1")
    lines.append(f"    slli    {dst_offset_reg}, {dst_offset_reg}, 3           # {dst_offset_reg} = i * {dst_element_size} (widened 64-bit)")

    # 读取 vs2[i]，并从单精度提升到双精度。
    lines.append("")
    lines.append(f"    # 读取 {vs2}[i] (float32) -> {source_rhs_fpr}，再提升到 float64")
    lines.append(f"    li      {csr_addr_reg}, {vs2_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {src_offset_reg}")
    lines.append(f"    {src_load_instr:<7} {source_rhs_fpr}, 0({addr_reg})")
    lines.append(f"    fcvt.d.s {source_rhs_fpr}, {source_rhs_fpr}")

    # 读取 vs1[i]，并从单精度提升到双精度。
    lines.append("")
    lines.append(f"    # 读取 {vs1}[i] (float32) -> {source_lhs_fpr}，再提升到 float64")
    lines.append(f"    li      {csr_addr_reg}, {vs1_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {src_offset_reg}")
    lines.append(f"    {src_load_instr:<7} {source_lhs_fpr}, 0({addr_reg})")
    lines.append(f"    fcvt.d.s {source_lhs_fpr}, {source_lhs_fpr}")

    # widened 目的寄存器元素按 64-bit 读写。
    lines.append("")
    lines.append(f"    # 读取 widened {vd}[i] (float64) -> {accum_value_fpr}")
    lines.append(f"    li      {csr_addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {dst_offset_reg}")
    lines.append(f"    {dst_load_instr:<7} {accum_value_fpr}, 0({addr_reg})")

    # 执行 widening 浮点乘加：ft1 = ft0 * ft2 + ft1
    lines.append("")
    lines.append("    # widening fused multiply-add")
    lines.append(
        f"    fmadd.d {accum_value_fpr}, {source_rhs_fpr}, {source_lhs_fpr}, {accum_value_fpr}"
        f"  # {accum_value_fpr} = widen({vs2}[i]) * widen({vs1}[i]) + {vd}[i]"
    )

    # 写回 widened 目标元素。
    lines.append("")
    lines.append(f"    # 写回 widened {vd}[i]")
    lines.append(f"    li      {csr_addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {dst_offset_reg}")
    lines.append(f"    {dst_store_instr:<7} {accum_value_fpr}, 0({addr_reg})")

    lines.append("")
    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")
    lines.append("")
    lines.append(f"{loop_label}_end:")

    return lines


# ============================================================================
# vmv4r.v 指令翻译 (whole register move)
# ============================================================================

def _build_whole_register_move_lines(context) -> list[str]:
    """Copy aligned whole register groups, independently of vl and vtype."""
    insn = context.instruction
    allocator = context.layout
    new_label = context.new_label
    lines = []

    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    vs2 = operands[1]

    vd_num = _parse_vector_register_number(vd)
    vs2_num = _parse_vector_register_number(vs2)

    registers = {"vmv1r.v": 1, "vmv2r.v": 2, "vmv4r.v": 4}[insn.opcode]
    if (
        vd_num % registers or vs2_num % registers
        or vd_num + registers > 32 or vs2_num + registers > 32
    ):
        raise ValueError(
            f"{insn.opcode} requires aligned groups of {registers} registers: {vd}, {vs2}"
        )

    dst_offset = allocator.get_offset(vd)
    src_offset = allocator.get_offset(vs2)
    total_bytes = registers * allocator.vreg_size

    # whole-register move 只有向量输入输出，但这里同样迁到 allocator，
    # 这样整份文件就不再混用“有的 handler 动态分配、有的手写 t0-t3"两套风格。
    temps = context.temp_register_allocator
    remaining_bytes_reg = temps.alloc_gpr()
    src_addr_reg = temps.alloc_gpr()
    value_reg = temps.alloc_gpr()
    dst_addr_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: copy {vs2}-v{vs2_num + registers - 1} -> {vd}-v{vd_num + registers - 1}")
    lines.append("    # 这是 whole-register move，不依赖 vl，按完整物理寄存器字节块复制")
    lines.append(f"    li      {remaining_bytes_reg}, {total_bytes}    # 需要复制的总字节数")

    loop_label = new_label(insn.opcode.replace('.', '_'))
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {remaining_bytes_reg}, {loop_label}_end")
    lines.append(f"    addi    {remaining_bytes_reg}, {remaining_bytes_reg}, -8          # 以 8 字节为单位倒序复制，避免额外比较")

    lines.append(f"    li      {src_addr_reg}, {src_offset}")
    lines.append(f"    add     {src_addr_reg}, t6, {src_addr_reg}")
    lines.append(f"    add     {src_addr_reg}, {src_addr_reg}, {remaining_bytes_reg}")
    lines.append(f"    ld      {value_reg}, 0({src_addr_reg})")

    lines.append(f"    li      {dst_addr_reg}, {dst_offset}")
    lines.append(f"    add     {dst_addr_reg}, t6, {dst_addr_reg}")
    lines.append(f"    add     {dst_addr_reg}, {dst_addr_reg}, {remaining_bytes_reg}")
    lines.append(f"    sd      {value_reg}, 0({dst_addr_reg})")

    lines.append(f"    j       {loop_label}")
    lines.append(f"{loop_label}_end:")

    return lines


# ============================================================================
# vfmv.v.f 指令翻译 (vector-scalar float move, fill)
# ============================================================================

def _build_vfmv_v_f_lines(context) -> list[str]:
    """
    翻译 vfmv.v.f 指令 (将标量浮点复制到所有向量元素)

    格式: vfmv.v.f vd, rs1
    语义: for i in range(vl): vd[i] = rs1

    QEMU vector_helper.c 语义 (使用 vmv_v_x helper):
        for (i = env->vstart; i < vl; i++) {
            vd[i] = rs1;  // 所有元素设置为 rs1
        }
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    # 解析操作数: vd, rs1
    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    rs1 = operands[1]

    # 获取偏移量
    vd_offset = allocator.get_offset(vd)
    element_size = state.sew // 8

    # 标量源 `rs1` 是浮点寄存器，因此这里只需动态分配地址/循环类 GPR temp 即可。
    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()

    # 生成注释
    lines.append(f"    # {insn.opcode}: {vd}[i] = {rs1} for all i")

    # 从 CSR 加载 vl
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)

    # 循环体
    loop_label = new_label("vfmv_v_f")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")

    # 计算元素偏移
    lines.append(f"    addi    {element_offset_reg}, {vl_reg}, -1")
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    # 加载标量 rs1
    # rs1 是浮点寄存器如 fa5
    # 使用同一个浮点值

    # 计算目标地址
    lines.append(f"    li      {addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")

    # 存储标量值到所有元素
    # 对于双精度: 复制 fa5 到每个元素
    if state.sew == 64:
        lines.append(f"    fsd     {rs1}, 0({addr_reg})")
    else:
        lines.append(f"    fsw     {rs1}, 0({addr_reg})")

    # 更新循环计数器
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")

    lines.append(f"{loop_label}_end:")

    return lines


# ============================================================================
# Scalar/vector floating-point moves of element zero
# ============================================================================

def _build_vfmv_s_f_lines(context) -> list[str]:
    """Copy the scalar FP operand to element zero when VL is nonzero."""
    vd, rs1 = context.instruction.operands
    scalar = normalize_fpr_name(rs1)
    if scalar is None:
        raise ValueError(f"Expected a floating-point register, got {rs1}")

    sew = context.state.sew
    temps = context.temp_register_allocator
    addr = temps.alloc_gpr()
    done = context.new_label("vfmv_s_f_done")
    lines: list[str] = []
    _emit_load_vl_from_csr(lines, addr, addr)
    lines.append(f"    beqz    {addr}, {done}")
    lines.extend(StateAccessEmitter.emit_address(addr, "t6", context.layout.get_offset(vd)).splitlines())
    value = scalar
    if sew == 32:
        # fsw alone would transfer the low bits of an invalid NaN box.
        value = temps.alloc_fpr()
        lines.append(f"    fsgnj.s {value}, {scalar}, {scalar}")
    lines.extend([f"    {_get_float_instr('store', sew):<7} {value}, 0({addr})", f"{done}:"])
    return lines


def _build_vfmv_f_s_lines(context) -> list[str]:
    """
    翻译 vfmv.f.s 指令 (将向量第 0 个浮点元素移动到标量浮点寄存器)

    格式: vfmv.f.s rd, vs2
    语义: rd = vs2[0]

    参考 QEMU `trans_vfmv_f_s()`：
        vec_element_loadi(..., rs2, 0, false)
        # 必要时对更窄的浮点值执行 NaN-box

    在本项目中的落地策略：
    - 向量寄存器内容保存在 `simulated_cpu_state` 中；
    - 第 0 个元素正好位于对应向量寄存器的起始偏移处；
    - 该指令不依赖 `vl`，直接读取元素 0；
    - 根据 SEW 选择加载指令: SEW=32 → flw, SEW=64 → fld；
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    lines = []

    # 解析操作数: rd, vs2
    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    rd = operands[0]
    vs2 = operands[1]

    # 向量寄存器第 0 个元素位于该寄存器在模拟状态块中的基址处。
    vs2_offset = allocator.get_offset(vs2)

    temps = context.temp_register_allocator
    addr_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: {rd} = {vs2}[0] (SEW={state.sew})")
    lines.append(f"    li      {addr_reg}, {vs2_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")

    # 根据 SEW 选择加载指令: SEW=32 → flw, SEW=64 → fld
    load_instr = _get_float_instr('load', state.sew)
    lines.append(f"    {load_instr:<8} {rd}, 0({addr_reg})")

    return lines


# ============================================================================
# vmv.v.i 指令翻译 (vector immediate move, fill)
# ============================================================================

def _build_vmv_v_i_lines(context) -> list[str]:
    """
    翻译 vmv.v.i 指令 (将 5-bit 有符号立即数复制到所有向量元素)

    格式: vmv.v.i vd, imm
    语义: for i in range(vl): vd[i] = sext(imm[4:0])

    参考 QEMU `trans_vmv_v_i()` / `GEN_VEXT_VMV_VX()`：
        simm = sextract64(imm, 0, 5)
        for each active element:
            vd[i] = (ETYPE)simm
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    imm = operands[1]

    vd_offset = allocator.get_offset(vd)
    element_size = state.sew // 8
    store_instr = _get_int_instr(state.sew, 'store')

    signed_imm = _integer_immediate(imm)

    # `vmv.v.i` 没有标量寄存器输入，但仍然会用到多个 GPR temp，
    # 统一迁移后可以避免后续同类 handler 继续复制旧写法。
    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    imm_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: {vd}[i] = {signed_imm} for all i")

    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)

    loop_label = new_label("vmv_v_i")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")

    lines.append(f"    addi    {element_offset_reg}, {vl_reg}, -1")
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    lines.append(f"    li      {imm_reg}, {signed_imm}")
    lines.append(f"    li      {addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {store_instr:<7} {imm_reg}, 0({addr_reg})")

    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")
    lines.append(f"{loop_label}_end:")

    return lines


# ============================================================================
# vmv.s.x 指令翻译 (vector scalar move, element 0 only)
# ============================================================================

def _build_vmv_s_x_lines(context) -> list[str]:
    """
    翻译 vmv.s.x 指令 (将标量整数写入向量元素 0)

    格式: vmv.s.x vd, rs1
    语义: vd[0] = rs1 (仅元素 0)

    QEMU trans_rvv.c.inc 语义:
        vd[0] = rs1  // 只写入第一个元素
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    lines = []

    # 解析操作数: vd, rs1
    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    rs1 = operands[1]

    # 获取偏移量
    vd_offset = allocator.get_offset(vd)
    element_size = state.sew // 8

    # 生成注释
    lines.append(f"    # {insn.opcode}: {vd}[0] = {rs1}")

    # `rs1` 如果本身就是 `t3/t4/...`，继续硬编码地址 temp 会直接覆盖语义值。
    # 因此这里把地址寄存器也改为动态分配。
    temps = context.temp_register_allocator
    addr_reg = temps.alloc_gpr()
    vl_reg = temps.alloc_gpr()
    end_label = context.new_label("vmv_s_x_end")
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=addr_reg)
    lines.append(f"    beqz    {vl_reg}, {end_label}")

    # 计算目标地址 (元素 0)
    lines.append(f"    li      {addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")

    # 存储 rs1 到 vd[0]
    if element_size == 8:
        lines.append(f"    sd      {rs1}, 0({addr_reg})")
    elif element_size == 4:
        lines.append(f"    sw      {rs1}, 0({addr_reg})")
    elif element_size == 2:
        lines.append(f"    sh      {rs1}, 0({addr_reg})")
    else:
        lines.append(f"    sb      {rs1}, 0({addr_reg})")

    lines.append(f"{end_label}:")
    return lines


# ============================================================================
# vmv.v.x 指令翻译 (vector scalar splat, all active elements)
# ============================================================================

def _build_vmv_v_x_lines(context) -> list[str]:
    """
    翻译 vmv.v.x 指令（将标量 GPR 广播到向量的前 vl 个元素）

    格式: vmv.v.x vd, rs1
    语义: for i in range(vl): vd[i] = (SEW)rs1

    与 QEMU `trans_vmv_v_x` / splat 行为一致：按当前 SEW 使用 sb/sh/sw/sd 写入模拟内存。
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    rs1 = operands[1]

    vd_offset = allocator.get_offset(vd)
    element_size = state.sew // 8
    store_instr = _get_int_instr(state.sew, "store")

    # 分配所有临时寄存器，避免与 rs1 冲突
    temps = context.temp_register_allocator
    val_reg = temps.alloc_gpr()
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: {vd}[i] = {rs1} for i in 0..vl-1 (SEW={state.sew})")
    lines.append(f"    mv      {val_reg}, {rs1}")

    # 显式传入寄存器，避免覆盖 val_reg
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)

    loop_label = new_label("vmv_v_x")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")

    lines.append(f"    addi    {element_offset_reg}, {vl_reg}, -1")
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    lines.append(f"    li      {addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {store_instr:<7} {val_reg}, 0({addr_reg})")

    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")
    lines.append(f"{loop_label}_end:")

    return lines


# ============================================================================
# vfredusum.vs 指令翻译 (浮点归约求和)
# ============================================================================

def _build_vfredusum_vs_lines(context) -> list[str]:
    """
    翻译 vfredusum.vs 指令 (浮点归约求和)

    格式: vfredusum.vs vd, vs1, vs2, vm
    语义: vd[0] = Σ vs1[i] + vs2[0] (i = 0 to vl-1)

    RISC-V V 规范语义:
        accum = 0
        for (i = 0; i < vl; i++) {
            accum += vs1[i];  // vs1 是被归约的向量
        }
        vd[0] = accum + vs2[0];  // vs2[0] 是初始值
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    # 解析操作数: vd, vs1, vs2
    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    vs1 = operands[1]  # 被归约的源向量
    vs2 = operands[2]  # 提供初始值 (vs2[0])

    # 获取偏移量
    vd_offset = allocator.get_offset(vd)
    vs1_offset = allocator.get_offset(vs1)
    vs2_offset = allocator.get_offset(vs2)

    element_size = state.sew // 8

    # `vfredusum.vs` 使用了两组 FPR temp 和多组地址计算寄存器。
    # 尽管它的操作数都是向量寄存器，但统一迁移后可以保证：
    # - helper 与 handler 的寄存器使用方式一致；
    # - 后续如果引入更复杂 form，也不需要再回头重构旧模板。
    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    accum_value_fpr = temps.alloc_fpr()
    source_value_fpr = temps.alloc_fpr()

    # 生成注释
    lines.append(f"    # {insn.opcode}: {vd}[0] = Σ{vs1}[i] + {vs2}[0]")

    end_label = new_label("vfredusum_done")
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)
    lines.append(f"    beqz    {vl_reg}, {end_label}")

    # ========== 1. 加载初始值 vs2[0] ==========
    load_instr = _get_float_instr('load', state.sew)
    lines.append(f"    # 加载初始值 {vs2}[0]")
    lines.append(f"    li      {addr_reg}, {vs2_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    {load_instr:<7} {accum_value_fpr}, 0({addr_reg})    # {accum_value_fpr} = {vs2}[0]")

    # ========== 2. 循环累加 ==========

    loop_label = new_label("vfredusum")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")

    # 计算元素偏移
    lines.append(f"    addi    {element_offset_reg}, {vl_reg}, -1")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines,
        insn=insn,
        new_label=new_label,
        element_index_reg=element_offset_reg,
        mask_chunk_reg=addr_reg,
        shift_reg=csr_addr_reg,
        label_prefix="vfredusum_mask_skip",
    )
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    # 加载 vs1[i]
    lines.append(f"    li      {addr_reg}, {vs1_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {load_instr:<7} {source_value_fpr}, 0({addr_reg})    # {source_value_fpr} = {vs1}[i]")

    # 累加
    add_instr = _get_float_instr('add', state.sew)
    lines.append(f"    {add_instr:<7} {accum_value_fpr}, {accum_value_fpr}, {source_value_fpr}    # {accum_value_fpr} += {source_value_fpr}")

    # 更新循环计数器
    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")

    lines.append(f"{loop_label}_end:")

    # ========== 3. 写回结果 vd[0] ==========
    store_instr = _get_float_instr('store', state.sew)
    lines.append(f"    # 写回结果到 {vd}[0]")
    lines.append(f"    li      {addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    {store_instr:<7} {accum_value_fpr}, 0({addr_reg})    # {vd}[0] = {accum_value_fpr}")

    lines.append(f"{end_label}:")
    return lines


def _build_vfredosum_vs_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2, vs1 = insn.operands[:3]
    sew = context.state.sew
    widening = insn.opcode.startswith("vfw")
    accumulator_sew = 2 * sew if widening else sew
    load = _get_float_instr("load", sew)
    load_seed = _get_float_instr("load", accumulator_sew)
    store = _get_float_instr("store", accumulator_sew)
    operation = {"vfredmin.vs": "min", "vfredmax.vs": "max"}.get(insn.opcode, "add")
    combine = _get_float_instr(operation, accumulator_sew)
    temps = context.temp_register_allocator
    remaining, pointer = temps.alloc_gpr(), temps.alloc_gpr()
    acc, value = temps.alloc_fpr(), temps.alloc_fpr()
    done = context.new_label("float_reduction_done")
    lines: list[str] = []

    def emit_lane(offset: int) -> list[str]:
        lines = [f"    {load:<7} {value}, {offset}({pointer})"]
        if widening:
            lines.append(f"    fcvt.d.s {value}, {value}")
        lines.append(f"    {combine:<7} {acc}, {acc}, {value}")
        return lines

    _emit_load_vl_from_csr(lines, remaining, remaining)
    lines.append(f"    beqz    {remaining}, {done}")
    lines.extend(StateAccessEmitter.emit_address(pointer, "t6", context.layout.get_offset(vs1)).splitlines())
    lines.append(f"    {load_seed:<7} {acc}, 0({pointer})")
    lines.extend(StateAccessEmitter.emit_address(pointer, "t6", context.layout.get_offset(vs2)).splitlines())
    lines.extend(_emit_float_lane_loop(context, remaining, pointer, sew // 8, emit_lane))
    lines.extend(StateAccessEmitter.emit_address(pointer, "t6", context.layout.get_offset(vd)).splitlines())
    lines.append(f"    {store:<7} {acc}, 0({pointer})")
    lines.append(f"{done}:")
    return lines


def _build_vfwadd_wv_lines(context) -> list[str]:
    vd, vs2, vs1 = context.instruction.operands[:3]
    temps = context.temp_register_allocator
    remaining = temps.alloc_gpr()
    lhs, rhs = temps.alloc_fpr(), temps.alloc_fpr()
    setup, steps, address = _lane_addresses(context, ((vd, 8), (vs2, 8), (vs1, 4)))
    done = context.new_label("vfwadd_done")

    def emit_lane(lane: int) -> list[str]:
        return [
            f"    fld     {lhs}, {address(vs2, 8, lane)}",
            f"    flw     {rhs}, {address(vs1, 4, lane)}",
            f"    fcvt.d.s {rhs}, {rhs}",
            f"    fadd.d  {lhs}, {lhs}, {rhs}",
            f"    fsd     {lhs}, {address(vd, 8, lane)}",
        ]

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        *_emit_lane_loop(context, remaining, steps, emit_lane), f"{done}:",
    ]


def _build_fp_to_narrow_or_integer_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2 = insn.operands[:2]
    size = context.state.sew // 8
    narrow = insn.opcode == "vfncvt.f.f.w"
    source_size = 8 if narrow else size
    temps = context.temp_register_allocator
    remaining, fp = temps.alloc_gpr(), temps.alloc_fpr()
    result = fp if narrow else temps.alloc_gpr()
    setup, steps, address = _lane_addresses(context, ((vd, size), (vs2, source_size)))
    done = context.new_label("fp_conversion_done")
    load = "flw" if source_size == 4 else "fld"
    convert = "fcvt.s.d" if narrow else ("fcvt.w.s" if size == 4 else "fcvt.l.d")
    store = "fsw" if narrow else _STORE[size]

    def emit_lane(lane: int) -> list[str]:
        return [
            f"    {load:<7} {fp}, {address(vs2, source_size, lane)}",
            f"    {convert} {result}, {fp}",
            f"    {store:<7} {result}, {address(vd, size, lane)}",
        ]

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        *_emit_lane_loop(context, remaining, steps, emit_lane), f"{done}:",
    ]


def _build_vcompress_vm_lines(context) -> list[str]:
    vd, vs2, selector = context.instruction.operands
    sew = context.state.sew
    size = sew // 8
    load = _get_int_instr(sew, "load")
    store = _get_int_instr(sew, "store")
    temps = context.temp_register_allocator
    remaining, src, dst, value = (temps.alloc_gpr() for _ in range(4))
    done = context.new_label("vcompress_vm_done")
    lines: list[str] = []
    _emit_load_vl_from_csr(lines, remaining, remaining)
    lines.append(f"    beqz    {remaining}, {done}")
    lines.extend(StateAccessEmitter.emit_address(src, "t6", context.layout.get_offset(vs2)).splitlines())
    lines.extend(StateAccessEmitter.emit_address(dst, "t6", context.layout.get_offset(vd)).splitlines())
    lines.extend(_emit_forward_loop(
        context, remaining, [
            f"    {load:<7} {value}, 0({src})",
            f"    {store:<7} {value}, 0({dst})",
            f"    addi    {dst}, {dst}, {size}",
        ], ((src, size),), mask_offset=context.layout.get_offset(selector), scratch=value,
    ))
    lines.append(f"{done}:")
    return lines


# ============================================================================
# vadd.vx 指令翻译 (整数向量-标量加法)
# ============================================================================

def _build_vadd_vx_lines(context) -> list[str]:
    """
    翻译 vadd.vx 指令 (整数向量-标量加法)

    格式: vadd.vx vd, vs2, rs1
    语义: vd[i] = vs2[i] + rs1

    翻译为标量循环:
        for i in range(vl):
            temp = load vs2[i]
            temp = temp + rs1
            store vd[i] = temp
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    vs2 = operands[1]
    rs1 = operands[2]

    vd_offset = allocator.get_offset(vd)
    vs2_offset = allocator.get_offset(vs2)

    sew = state.sew
    element_size = sew // 8
    load_instr = _get_int_instr(sew, 'load')
    store_instr = _get_int_instr(sew, 'store')
    add_instr = _get_int_instr(sew, 'add')

    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    rhs_value_reg = temps.alloc_gpr()
    val_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: {vd}[i] = {vs2}[i] + {rs1}")

    # 保存 rs1 到临时寄存器以避免冲突
    lines.append(f"    mv      {val_reg}, {rs1}")

    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)

    loop_label = new_label("vadd_vx")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")

    # 计算元素偏移
    lines.append(f"    addi    {element_offset_reg}, {vl_reg}, -1")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines, insn=insn, new_label=new_label,
        element_index_reg=element_offset_reg,
        mask_chunk_reg=addr_reg, shift_reg=csr_addr_reg,
        label_prefix="vadd_vx_mask_skip",
    )
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    # 加载 vs2[i]
    lines.append(f"    li      {csr_addr_reg}, {vs2_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {load_instr:<7} {rhs_value_reg}, 0({addr_reg})")

    # 加 rs1
    lines.append(f"    {add_instr:<7} {rhs_value_reg}, {rhs_value_reg}, {val_reg}")

    # 存储结果
    lines.append(f"    li      {csr_addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {store_instr:<7} {rhs_value_reg}, 0({addr_reg})")

    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")

    lines.append(f"{loop_label}_end:")

    return lines


# ============================================================================
# vid.v 指令翻译 (向量索引生成)
# ============================================================================

def _build_vid_v_lines(context) -> list[str]:
    """
    翻译 vid.v 指令 (向量索引生成)

    格式: vid.v vd
    语义: vd[i] = i

    翻译为标量循环:
        for i in range(vl):  # vl 从 CSR 动态读取
            store vd[i] = i
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    operands = insn.operands
    if len(operands) < 1:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]

    vd_offset = allocator.get_offset(vd)
    sew = state.sew
    element_size = sew // 8
    store_instr = _get_int_instr(sew, 'store')

    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    idx_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: {vd}[i] = i")

    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)

    loop_label = new_label("vid_v")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")

    # 保存索引值 i = vl_reg - 1
    lines.append(f"    addi    {idx_reg}, {vl_reg}, -1           # {idx_reg} = i = vl - 1")
    # 计算字节偏移: i * element_size
    lines.append(f"    addi    {element_offset_reg}, {vl_reg}, -1")
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)

    # 存储 vd[i] = i
    lines.append(f"    li      {addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {element_offset_reg}")
    lines.append(f"    {store_instr:<7} {idx_reg}, 0({addr_reg})          # {vd}[i] = i")

    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")

    lines.append(f"{loop_label}_end:")

    return lines


# ============================================================================
# vfncvt.f.xu.w 指令翻译 (narrowing unsigned int -> float)
# ============================================================================

def _build_vfncvt_f_xu_w_lines(context) -> list[str]:
    """
    翻译 vfncvt.f.xu.w 指令 (narrowing 无符号整数 -> 浮点)

    格式: vfncvt.f.xu.w vd, vs2
    语义: vd[i] = float(vs2[i]) (输入 SEW*2 无符号整数, 输出 SEW 浮点)

    翻译为标量循环:
        for i in range(vl):
            temp = load uint64(vs2[i])    # ld
            fpr = fcvt.s.lu(temp)         # 64-bit uint -> 32-bit float
            store float32(vd[i]) = fpr    # fsw

    当前支持范围: e64 -> e32 (SEW=32)
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []

    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    vs2 = operands[1]

    output_sew = state.sew
    input_sew = output_sew * 2

    if output_sew != 32:
        raise ValueError(
            f"vfncvt.f.xu.w 当前仅支持输出 SEW=32 (e64 -> e32), "
            f"实际为 SEW={state.sew}"
        )

    vd_offset = allocator.get_offset(vd)
    vs2_offset = allocator.get_offset(vs2)

    src_element_size = input_sew // 8     # 8 bytes (ld)
    dst_element_size = output_sew // 8    # 4 bytes (fsw)

    temps = context.temp_register_allocator
    vl_reg = temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    src_offset_reg = temps.alloc_gpr()
    dst_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()
    int_val_reg = temps.alloc_gpr()
    float_val_fpr = temps.alloc_fpr()

    lines.append(f"# vfncvt.f.xu.w {vd}, {vs2} (scalar mode)")
    lines.append(f"# Semantic: {vd}[i] = float({vs2}[i]), e{input_sew} -> e{output_sew}")
    lines.append("")

    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)
    lines.append("")

    loop_label = new_label("vfncvt")
    lines.append(f"{loop_label}:")
    lines.append(f"    beqz    {vl_reg}, {loop_label}_end")
    lines.append("")

    # 计算源偏移 (unsigned int 宽度)
    lines.append("    # 计算源偏移 (uint64)")
    lines.append(f"    addi    {src_offset_reg}, {vl_reg}, -1")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines, insn=insn, new_label=new_label,
        element_index_reg=src_offset_reg,
        mask_chunk_reg=addr_reg, shift_reg=csr_addr_reg,
        label_prefix="vfncvt_mask_skip",
    )
    _emit_element_shift(lines, src_element_size, shift_reg=src_offset_reg)

    # 计算目标偏移 (float 宽度)
    lines.append("    # 计算目标偏移 (float32)")
    lines.append(f"    addi    {dst_offset_reg}, {vl_reg}, -1")
    _emit_element_shift(lines, dst_element_size, shift_reg=dst_offset_reg)

    # 加载 unsigned int 源
    lines.append("")
    lines.append(f"    # 加载 {vs2}[i] (uint64)")
    lines.append(f"    li      {csr_addr_reg}, {vs2_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {src_offset_reg}")
    lines.append(f"    ld      {int_val_reg}, 0({addr_reg})")

    # 转换为 float (32-bit)
    lines.append("")
    lines.append(f"    # 转换为 float32 (fcvt.s.lu)")
    lines.append(f"    fcvt.s.lu {float_val_fpr}, {int_val_reg}")

    # 存储 float 结果
    lines.append("")
    lines.append(f"    # 写回 {vd}[i] (float32)")
    lines.append(f"    li      {csr_addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {csr_addr_reg}")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {dst_offset_reg}")
    lines.append(f"    fsw     {float_val_fpr}, 0({addr_reg})")

    lines.append("")
    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")
    lines.append("")
    lines.append(f"{loop_label}_end:")

    return lines


def _build_vslideup_vi_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2, immediate = insn.operands[:3]
    offset = _integer_immediate(immediate, unsigned=True)
    size = context.state.sew // 8
    byte_offset = offset * size
    masked = uses_explicit_v0_mask(insn)
    temps = context.temp_register_allocator
    remaining, src, dst, value = (temps.alloc_gpr() for _ in range(4))
    done = context.new_label("vslideup_vi_done")
    lines: list[str] = []
    _emit_load_vl_from_csr(lines, remaining, remaining)
    if offset:
        lines.append(f"    addi    {remaining}, {remaining}, {-offset}")
    lines.append(f"    blez    {remaining}, {done}")
    lines.extend(StateAccessEmitter.emit_address(src, "t6", context.layout.get_offset(vs2)).splitlines())
    dst_offset = context.layout.get_offset(vd) + byte_offset
    lines.extend(StateAccessEmitter.emit_address(dst, "t6", dst_offset).splitlines())
    lines.extend(_emit_copy_loop(
        context, remaining, src, dst, value, size,
        pack_words=not masked and size < 8 and byte_offset % 8 == 0,
        mask_offset=context.layout.get_offset("v0") if masked else None,
        mask_start=offset,
    ))
    lines.append(f"{done}:")
    return lines


def _build_integer_lines(context) -> list[str]:
    """Lower bit operations, extension and integer multiply-accumulate."""
    insn, state, layout = context.instruction, context.state, context.layout
    op = insn.opcode
    operands = insn.operands
    sew = state.sew
    source_sew = sew // 2 if op == "vzext.vf2" else sew
    destination_sew = sew * 2 if op == "vwmacc.vv" else sew
    if source_sew not in SUPPORTED_INT_SEW or destination_sew not in SUPPORTED_INT_SEW:
        raise ValueError(f"{op} does not support SEW={sew}")
    source = operands[2] if op == "vmacc.vx" else operands[1]
    vector_rhs = op in ("vor.vv", "vwmacc.vv")
    sources = [(source, source_sew)]
    if vector_rhs:
        sources.append((operands[2], source_sew))
    _validate_vector_groups(context, destination_sew, sources)

    immediate = None
    if op.endswith(".vi"):
        immediate = _integer_immediate(operands[2], unsigned=op in ("vsll.vi", "vsrl.vi"))
    scalar = operands[1] if op == "vmacc.vx" else operands[2] if op.endswith(".vx") else None
    unsigned_load = op in ("vsrl.vi", "vsrl.vx", "vzext.vf2")
    load = ({8: "lbu", 16: "lhu", 32: "lwu", 64: "ld"}[source_sew]
            if unsigned_load else _get_int_instr(source_sew, "load"))
    store = _get_int_instr(destination_sew, "store")
    temps = context.temp_register_allocator
    vl, src = temps.alloc_gpr(), temps.alloc_gpr()
    dst = src if source == operands[0] and source_sew == destination_sew else temps.alloc_gpr()
    value, rhs = temps.alloc_gpr(), temps.alloc_gpr()
    rhs_ptr = None
    if vector_rhs:
        rhs_ptr = (src if operands[2] == source else
                   dst if operands[2] == operands[0] and source_sew == destination_sew else
                   temps.alloc_gpr())
    masked = uses_explicit_v0_mask(insn)
    if masked:
        index, mask, scratch, mask_ptr = (temps.alloc_gpr() for _ in range(4))
    lines = [f"    # {op} {insn.op_str}"]
    _emit_load_vl_from_csr(lines, vl, dst)
    loop = context.new_label(op.replace('.', '_'))
    lines.append(f"    beqz    {vl}, {loop}_end")
    pointers = [(src, source, source_sew // 8)]
    if dst != src:
        pointers.append((dst, operands[0], destination_sew // 8))
    if rhs_ptr and rhs_ptr not in (src, dst):
        pointers.append((rhs_ptr, operands[2], source_sew // 8))
    for pointer, register, _ in pointers:
        lines.extend((f"    li      {pointer}, {layout.get_offset(register)}",
                      f"    add     {pointer}, t6, {pointer}"))
    if masked:
        lines.append(f"    add     {mask_ptr}, t6, zero")
    if not masked and op in ("vmacc.vx", "vwmacc.vv"):
        unroll = 8
        value_next, rhs_next = (temps.alloc_gpr() for _ in range(2))
        lines.extend((f"    li      {rhs}, {unroll}",
                      f"    bltu    {vl}, {rhs}, {loop}_remainder",
                      f"{loop}_unrolled:"))
        # Keep widening traversal forward and read each pair before storing it.
        for first in range(0, unroll, 2):
            for lane, product in ((first, value), (first + 1, value_next)):
                lines.append(f"    {load:<7} {product}, {lane * source_sew // 8}({src})")
            if rhs_ptr:
                for lane, factor in ((first, rhs), (first + 1, rhs_next)):
                    lines.append(f"    {load:<7} {factor}, {lane * source_sew // 8}({rhs_ptr})")
            lines.extend((f"    mul     {value}, {value}, {scalar if scalar else rhs}",
                          f"    mul     {value_next}, {value_next}, {scalar if scalar else rhs_next}"))
            for lane, accum in ((first, rhs), (first + 1, rhs_next)):
                lines.append(f"    {_get_int_instr(destination_sew, 'load'):<7} {accum}, {lane * destination_sew // 8}({dst})")
            lines.extend((f"    add     {value}, {value}, {rhs}",
                          f"    add     {value_next}, {value_next}, {rhs_next}"))
            for lane, product in ((first, value), (first + 1, value_next)):
                lines.append(f"    {store:<7} {product}, {lane * destination_sew // 8}({dst})")
        for pointer, _, size in pointers:
            lines.append(f"    addi    {pointer}, {pointer}, {unroll * size}")
        lines.extend((f"    addi    {vl}, {vl}, {-unroll}", f"    li      {rhs}, {unroll}",
                      f"    bgeu    {vl}, {rhs}, {loop}_unrolled",
                      f"{loop}_remainder:", f"    beqz    {vl}, {loop}_end"))
    if not masked and sew < 64 and op in ("vand.vi", "vor.vv", "vsll.vi", "vsrl.vi", "vsrl.vx"):
        # State slots are aligned; lane masks prevent shifts crossing elements.
        # The scalar remainder touches only active bytes when vl is not a word.
        lanes = 64 // sew
        lines.extend((f"    li      {rhs}, {lanes}",
                      f"    bltu    {vl}, {rhs}, {loop}_remainder"))
        if op != "vor.vv":
            word_mask = temps.alloc_gpr()
            lane_mask = (1 << sew) - 1
            shift = immediate & (sew - 1) if immediate is not None else None
            if op == "vsrl.vx":
                repeat = sum(1 << bit for bit in range(0, 64, sew))
                lines.extend((f"    andi    {rhs}, {scalar}, {sew - 1}",
                              f"    li      {word_mask}, {lane_mask}",
                              f"    srl     {word_mask}, {word_mask}, {rhs}",
                              f"    li      {value}, {repeat}",
                              f"    mul     {word_mask}, {word_mask}, {value}"))
            elif op == "vand.vi":
                lane_mask &= immediate
            elif op == "vsrl.vi":
                lane_mask >>= shift
            else:
                lane_mask = (lane_mask << shift) & lane_mask
            if op != "vsrl.vx":
                mask_value = sum(lane_mask << bit for bit in range(0, 64, sew))
                lines.append(f"    li      {word_mask}, {mask_value}")
        lines.extend((f"{loop}_word:", f"    ld      {value}, 0({src})"))
        if op == "vor.vv":
            lines.extend((f"    ld      {rhs}, 0({rhs_ptr})",
                          f"    or      {value}, {value}, {rhs}"))
        else:
            if op == "vsrl.vx":
                lines.extend((f"    andi    {rhs}, {scalar}, {sew - 1}",
                              f"    srl     {value}, {value}, {rhs}"))
            elif op != "vand.vi":
                shift_op = "slli" if op == "vsll.vi" else "srli"
                lines.append(f"    {shift_op:<7} {value}, {value}, {shift}")
            lines.append(f"    and     {value}, {value}, {word_mask}")
        lines.append(f"    sd      {value}, 0({dst})")
        for pointer, _, _ in pointers:
            lines.append(f"    addi    {pointer}, {pointer}, 8")
        lines.extend((f"    addi    {vl}, {vl}, {-lanes}",
                      f"    li      {rhs}, {lanes}",
                      f"    bgeu    {vl}, {rhs}, {loop}_word", f"{loop}_remainder:",
                      f"    beqz    {vl}, {loop}_end"))
    # Forward traversal preserves legal overlapping widening sources.
    if masked:
        lines.extend((f"{loop}_mask_chunk:", f"    li      {scratch}, 64",
                      f"    mv      {index}, {vl}",
                      f"    bleu    {vl}, {scratch}, {loop}_mask_length",
                      f"    li      {index}, 64", f"{loop}_mask_length:",
                      f"    sub     {vl}, {vl}, {index}", f"    ld      {mask}, 0({mask_ptr})",
                      f"    addi    {mask_ptr}, {mask_ptr}, 8"))
    lines.append(f"{loop}:")
    branchless_add = masked and op == "vadd.vi"
    skip = context.new_label("integer_mask_skip") if masked and not branchless_add else None
    if masked:
        # Masked data destinations cannot overlap v0, so a loaded mask word
        # remains valid throughout this source instruction.
        lines.append(f"    andi    {scratch}, {mask}, 1")
        if branchless_add:
            lines.append(f"    neg     {scratch}, {scratch}")
        else:
            lines.append(f"    beqz    {scratch}, {skip}")
    lines.append(f"    {load:<7} {value}, 0({src})")
    if rhs_ptr:
        lines.append(f"    {load:<7} {rhs}, 0({rhs_ptr})")

    if op == "vand.vi":
        lines.append(f"    andi    {value}, {value}, {immediate}")
    elif op == "vadd.vi":
        lines.append(f"    addi    {value}, {value}, {immediate}")
    elif op == "vor.vv":
        lines.append(f"    or      {value}, {value}, {rhs}")
    elif op in ("vsll.vi", "vsrl.vi"):
        shift = "slli" if op == "vsll.vi" else "srli"
        lines.append(f"    {shift:<7} {value}, {value}, {immediate & (sew - 1)}")
    elif op == "vsrl.vx":
        lines.extend((f"    andi    {rhs}, {scalar}, {sew - 1}", f"    srl     {value}, {value}, {rhs}"))
    elif op == "vsub.vx":
        lines.append(f"    sub     {value}, {value}, {scalar}")
    elif op in ("vmacc.vx", "vwmacc.vv"):
        lines.append(f"    mul     {value}, {value}, {scalar if scalar else rhs}")

    if op in ("vmacc.vx", "vwmacc.vv"):
        lines.extend((
            f"    {_get_int_instr(destination_sew, 'load'):<7} {rhs}, 0({dst})",
            f"    add     {value}, {value}, {rhs}",
        ))
    if branchless_add:
        # Integer add cannot raise floating exceptions; selecting old vd also
        # preserves masked-off elements when vd and vs2 are different groups.
        lines.extend((f"    {_get_int_instr(destination_sew, 'load'):<7} {rhs}, 0({dst})",
                      f"    xor     {value}, {value}, {rhs}",
                      f"    and     {value}, {value}, {scratch}",
                      f"    xor     {value}, {value}, {rhs}"))
    lines.append(f"    {store:<7} {value}, 0({dst})")
    if skip:
        lines.append(f"{skip}:")
    if masked:
        lines.extend((f"    srli    {mask}, {mask}, 1", f"    addi    {index}, {index}, -1"))
    for pointer, _, size in pointers:
        lines.append(f"    addi    {pointer}, {pointer}, {size}")
    if masked:
        lines.extend((f"    bnez    {index}, {loop}",
                      f"    bnez    {vl}, {loop}_mask_chunk", f"{loop}_end:"))
    else:
        lines.extend((f"    addi    {vl}, {vl}, -1", f"    bnez    {vl}, {loop}", f"{loop}_end:"))
    return lines


def _build_vmseq_vi_lines(context) -> list[str]:
    """Accumulate one mask byte before writing it, preserving inactive bits."""
    insn, state, layout = context.instruction, context.state, context.layout
    vd, vs2, immediate = insn.operands[:3]
    immediate = _integer_immediate(immediate)
    _validate_vector_groups(context, 1, ((vs2, state.sew),))
    temps = context.temp_register_allocator
    vl, src, dst, value, result, bit, scratch = (temps.alloc_gpr() for _ in range(7))
    masked = uses_explicit_v0_mask(insn)
    if masked:
        mask_address, enabled = (temps.alloc_gpr() for _ in range(2))
    size = state.sew // 8
    load = _get_int_instr(state.sew, 'load')
    loop = context.new_label("vmseq_vi")
    lines = [f"    # {insn.opcode} {insn.op_str}"]
    _emit_load_vl_from_csr(lines, vl, dst)
    lines.extend((f"    beqz    {vl}, {loop}_end",
                  f"    li      {src}, {layout.get_offset(vs2)}", f"    add     {src}, t6, {src}",
                  f"    li      {dst}, {layout.get_offset(vd)}", f"    add     {dst}, t6, {dst}"))
    if masked:
        lines.append(f"    mv      {mask_address}, t6")
    lines.extend((f"    li      {scratch}, 8", f"    bltu    {vl}, {scratch}, {loop}_tail",
                  f"{loop}:", f"    li      {result}, 0"))
    # All eight sources are read before the byte store, including when vd or
    # the input mask overlaps vs2. Only internal state loads are speculated.
    for lane in range(8):
        lines.extend((f"    {load:<7} {value}, {lane * size}({src})",
                      f"    addi    {value}, {value}, {-immediate}",
                      f"    seqz    {value}, {value}"))
        if lane:
            lines.append(f"    slli    {value}, {value}, {lane}")
        lines.append(f"    or      {result}, {result}, {value}")
    if masked:
        lines.extend((f"    lbu     {enabled}, 0({mask_address})",
                      f"    lbu     {scratch}, 0({dst})",
                      f"    and     {result}, {result}, {enabled}",
                      f"    not     {enabled}, {enabled}",
                      f"    and     {scratch}, {scratch}, {enabled}",
                      f"    or      {result}, {result}, {scratch}",
                      f"    addi    {mask_address}, {mask_address}, 1"))
    lines.extend((f"    sb      {result}, 0({dst})",
                  f"    addi    {src}, {src}, {8 * size}", f"    addi    {dst}, {dst}, 1",
                  f"    addi    {vl}, {vl}, -8", f"    li      {scratch}, 8",
                  f"    bgeu    {vl}, {scratch}, {loop}", f"{loop}_tail:",
                  f"    beqz    {vl}, {loop}_end", f"    lbu     {result}, 0({dst})",
                  f"    li      {bit}, 1"))
    if masked:
        lines.append(f"    lbu     {enabled}, 0({mask_address})")
    lines.extend((f"{loop}_bit:", f"    {load:<7} {value}, 0({src})",
                  f"    addi    {value}, {value}, {-immediate}",
                  f"    seqz    {value}, {value}", f"    neg     {value}, {value}"))
    lines.append(f"    and     {scratch}, {bit}, {enabled}" if masked else f"    mv      {scratch}, {bit}")
    lines.extend((f"    and     {value}, {value}, {scratch}", f"    not     {scratch}, {scratch}",
                  f"    and     {result}, {result}, {scratch}", f"    or      {result}, {result}, {value}",
                  f"    slli    {bit}, {bit}, 1", f"    addi    {src}, {src}, {size}",
                  f"    addi    {vl}, {vl}, -1", f"    bnez    {vl}, {loop}_bit",
                  f"    sb      {result}, 0({dst})", f"{loop}_end:"))
    return lines


def _emit_fp16_to_fp32(
    lines: List[str], new_label, value: str, sign: str, exponent: str, fraction: str
) -> None:
    """Exact binary16 widening using RV64GC, including canonical NaN and NV."""
    label = new_label("fp16_widen")
    lines.extend((
        f"    srli    {sign}, {value}, 15",
        f"    slli    {sign}, {sign}, 31",
        f"    srli    {exponent}, {value}, 10",
        f"    andi    {exponent}, {exponent}, 31",
        f"    andi    {fraction}, {value}, 1023",
        f"    beqz    {exponent}, {label}_subnormal",
        f"    li      {value}, 31",
        f"    beq     {exponent}, {value}, {label}_special",
        f"    addi    {exponent}, {exponent}, 112",
        f"    j       {label}_pack",
        f"{label}_subnormal:",
        f"    li      {value}, 0",
        f"    beqz    {fraction}, {label}_signed",
        f"    li      {exponent}, 113",
        f"{label}_normalize:",
        f"    andi    {value}, {fraction}, 1024",
        f"    bnez    {value}, {label}_normalized",
        f"    slli    {fraction}, {fraction}, 1",
        f"    addi    {exponent}, {exponent}, -1",
        f"    j       {label}_normalize",
        f"{label}_normalized:",
        f"    andi    {fraction}, {fraction}, 1023",
        f"{label}_pack:",
        f"    slli    {exponent}, {exponent}, 23",
        f"    slli    {fraction}, {fraction}, 13",
        f"    or      {value}, {sign}, {exponent}",
        f"    or      {value}, {value}, {fraction}",
        f"    j       {label}_end",
        f"{label}_special:",
        f"    li      {value}, 0x7f800000",
        f"    beqz    {fraction}, {label}_signed",
        f"    andi    {exponent}, {fraction}, 512",
        f"    bnez    {exponent}, {label}_nan",
        "    csrsi   fflags, 16",
        f"{label}_nan:",
        f"    li      {value}, 0x7fc00000",
        f"    j       {label}_end",
        f"{label}_signed:",
        f"    or      {value}, {value}, {sign}",
        f"{label}_end:",
    ))


def _build_float_conversion_lines(context) -> list[str]:
    insn, state, layout = context.instruction, context.state, context.layout
    widening = insn.opcode == "vfwcvt.f.f.v"
    if state.sew not in ((16, 32) if widening else (32, 64)):
        raise ValueError(f"{insn.opcode} does not support SEW={state.sew}")
    destination_sew = state.sew * 2 if widening else state.sew
    vd, vs2 = insn.operands[:2]
    _validate_vector_groups(context, destination_sew, ((vs2, state.sew),))
    temps = context.temp_register_allocator
    vl, src, dst, value = (temps.alloc_gpr() for _ in range(4))
    masked = uses_explicit_v0_mask(insn)
    if masked:
        index, mask, scratch = (temps.alloc_gpr() for _ in range(3))
    half = widening and state.sew == 16
    if half:
        sign, exponent, fraction = (temps.alloc_gpr() for _ in range(3))
    else:
        fp = temps.alloc_fpr()
    lines = [f"    # {insn.opcode} {insn.op_str}"]
    _emit_load_vl_from_csr(lines, vl, dst)
    loop = context.new_label("float_convert")
    lines.append(f"    beqz    {vl}, {loop}_end")
    for pointer, register in ((src, vs2), (dst, vd)):
        lines.extend((f"    li      {pointer}, {layout.get_offset(register)}",
                      f"    add     {pointer}, t6, {pointer}"))
    if masked:
        lines.append(f"    li      {index}, 0")
    lines.append(f"{loop}:")
    skip = (_maybe_emit_mask_skip_guard(lines, insn, context.new_label, index, mask, scratch,
                                       "convert_mask_skip") if masked else None)
    if half:
        lines.append(f"    lhu     {value}, 0({src})")
        _emit_fp16_to_fp32(lines, context.new_label, value, sign, exponent, fraction)
    elif widening:
        lines.extend((f"    flw     {fp}, 0({src})", f"    fcvt.d.s {fp}, {fp}"))
    else:
        conversion = "fcvt.s.w" if state.sew == 32 else "fcvt.d.l"
        lines.extend((
            f"    {_get_int_instr(state.sew, 'load'):<7} {value}, 0({src})",
            f"    {conversion} {fp}, {value}",
        ))
    if half:
        lines.append(f"    sw      {value}, 0({dst})")
    else:
        lines.append(f"    {_get_float_instr('store', destination_sew):<7} {fp}, 0({dst})")
    if skip:
        lines.append(f"{skip}:")
        lines.append(f"    addi    {index}, {index}, 1")
    lines.extend((f"    addi    {src}, {src}, {state.sew // 8}",
                  f"    addi    {dst}, {dst}, {destination_sew // 8}",
                  f"    addi    {vl}, {vl}, -1", f"    bnez    {vl}, {loop}", f"{loop}_end:"))
    return lines
