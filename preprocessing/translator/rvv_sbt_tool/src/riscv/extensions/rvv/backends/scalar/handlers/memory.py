# src/riscv/extensions/rvv/backends/scalar/handlers/memory.py
"""
RVV 内存指令翻译模块

将 RVV 向量内存指令翻译为标量 RISC-V 汇编代码

支持的指令:
- vle64.v: 向量加载 (Vector Load Element, 64-bit)
- vse64.v: 向量存储 (Vector Store Element, 64-bit)
- vle32.v: 向量加载 (32-bit)
- vse32.v: 向量存储 (32-bit)
- vlse64.v / vsse64.v: 带步长加载/存储 (64-bit)
- vlse32.v / vsse32.v: 带步长加载/存储 (32-bit)

翻译策略:
- 从 CSR 动态读取 vl
- 使用标量循环逐元素搬运
- 内存地址由通用寄存器提供
- 向量数据存储在 simulated_cpu_state 内存块中
"""

from typing import List

from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.scalar.support import (
    _LOAD,
    _LOAD_UNSIGNED,
    _STORE,
    _emit_copy_loop,
    _emit_element_shift,
    _emit_forward_loop,
    _emit_lane_loop,
    _lane_addresses,
    _load_state,
    _resume_unmasked,
    _parse_vector_register_number,
    _maybe_emit_mask_skip_guard,
    _validate_vector_groups,
)
from riscv.extensions.rvv.instruction import uses_explicit_v0_mask
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.extensions.rvv.runtime.layout import CSR_OFFSETS, SimulatedStateLayout
from riscv.extensions.rvv.translation.contracts import InstructionValidationError
from riscv.extensions.rvv.translation.temps import TempRegisterAllocator
from riscv.frontend.model import RVInstruction


# ============================================================================
# 辅助函数 (复用 rvv_arithmetic.py 的模式)
# ============================================================================

# 支持的 SEW 值
SUPPORTED_SEW = {8, 16, 32, 64}


def _validate_sew(sew: int) -> None:
    """验证 SEW 值是否有效"""
    if sew not in SUPPORTED_SEW:
        raise ValueError(f"不支持的 SEW 值: {sew} (支持: {SUPPORTED_SEW})")


def _get_float_load_instr(sew: int) -> str:
    return {32: "flw", 64: "fld"}[sew]


def _get_float_store_instr(sew: int) -> str:
    return {32: "fsw", 64: "fsd"}[sew]


def _get_int_load_instr(sew: int) -> str:
    """
    根据 SEW 返回整数加载指令

    用于整数向量指令 (vle8/16/32.v)
    - 64-bit: ld (64位)
    - 32-bit: lw (32位，符号扩展)
    - 16-bit: lh (16位，符号扩展)
    - 8-bit:  lb (8位，符号扩展)
    """
    _validate_sew(sew)
    if sew == 64:
        return 'ld'
    elif sew == 32:
        return 'lw'
    elif sew == 16:
        return 'lh'
    else:  # sew == 8
        return 'lb'


def _get_int_store_instr(sew: int) -> str:
    """
    根据 SEW 返回整数存储指令

    用于整数向量指令 (vse8/16/32.v)
    - 64-bit: sd (64位)
    - 32-bit: sw (32位)
    - 16-bit: sh (16位)
    - 8-bit:  sb (8位)
    """
    _validate_sew(sew)
    if sew == 64:
        return 'sd'
    elif sew == 32:
        return 'sw'
    elif sew == 16:
        return 'sh'
    else:  # sew == 8
        return 'sb'




def _emit_load_vl_from_csr(
    lines: List[str],
    vl_reg: str = "t0",
    addr_reg: str = "t1"
) -> None:
    """
    从 CSR 加载 `vl` 到指定寄存器。

    之所以把目标寄存器和地址寄存器都参数化，是因为内存类 handler
    需要避免与指令语义中已经出现的 `t*` 寄存器发生硬冲突。
    """
    vl_offset = CSR_OFFSETS['vl']
    lines.append("    # 从 CSR 加载 vl")
    lines.append(f"    li      {addr_reg}, {vl_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    lines.append(f"    ld      {vl_reg}, 0({addr_reg})  # {vl_reg} = vl (from CSR)")






def _get_segment_group_offsets(
    base_reg: str,
    state: StateTracker,
    allocator: SimulatedStateLayout,
    segment_count: int,
    eew: int,
) -> List[int]:
    """Locate fields by source EMUL; fractional fields still start in separate registers."""
    emul = state.lmul * eew / state.sew
    group_regs = max(1, int(emul))
    base_num = _parse_vector_register_number(base_reg)
    if (emul < 0.125 or emul * segment_count > 8 or base_num % group_regs
            or base_num + segment_count * group_regs > 32):
        raise ValueError(f"Invalid NF={segment_count}/EMUL={emul:g} register group: {base_reg}")
    return [
        allocator.get_offset(f"v{base_num + index * group_regs}")
        for index in range(segment_count)
    ]


def _parse_memory_operands(
    insn: RVInstruction,
    expect_stride: bool
) -> tuple[str, str | None]:
    """
    解析内存类指令中的 base / stride 操作数。

    支持格式：
    - `vd, (rs1)` 或 `vs3, (rs1)`
    - `vd, (rs1), rs2` 或 `vs3, (rs1), rs2`
    """
    operands = insn.operands
    rs1 = operands[1].strip().partition("(")[2].removesuffix(")").strip()
    if not expect_stride:
        return rs1, None
    rs2 = operands[2].strip()
    if not rs2:
        raise ValueError(f"无法解析 stride operand: {insn.opcode} {insn.op_str}")
    return rs1, rs2


def _build_whole_register_memory_lines(context) -> list[str]:
    """Copy whole source registers with scalar accesses matching base alignment."""
    insn = context.instruction
    guest_base, _ = _parse_memory_operands(insn, expect_stride=False)
    layout = context.layout
    total_bytes = int(insn.opcode[2]) * layout.vreg_size
    is_store = insn.opcode.startswith("vs")
    temps = context.temp_register_allocator
    slot, value, guest, remaining = (temps.alloc_gpr() for _ in range(4))
    narrow = context.new_label("whole_reg_narrow")
    bytewise, done = f"{narrow}_byte", f"{narrow}_done"
    resume = f"{narrow}_resume"
    lines = StateAccessEmitter.emit_address(slot, "t6", layout.get_offset(insn.operands[0])).splitlines()
    lines.extend([
        *_load_state(remaining, "vstart"), f"    bnez    {remaining}, {resume}",
        f"    andi    {value}, {guest_base}, 7",
        f"    bnez    {value}, {narrow}",
    ])
    fixed_copy = total_bytes == layout.vreg_size
    if fixed_copy:
        guest_address = guest_base
        block_bytes = total_bytes
    else:
        guest_address = guest
        block_bytes = 64 if insn.opcode == "vs2r.v" else 32
        loop = context.new_label("whole_reg_words")
        lines.extend([
            f"    mv      {guest}, {guest_base}",
            f"    li      {remaining}, {total_bytes}",
            f"{loop}:",
        ])
    src, dst = (slot, guest_address) if is_store else (guest_address, slot)
    for offset in range(0, block_bytes, 8):
        lines.extend([f"    ld      {value}, {offset}({src})", f"    sd      {value}, {offset}({dst})"])
    if not fixed_copy:
        lines.extend([
            f"    addi    {src}, {src}, {block_bytes}",
            f"    addi    {dst}, {dst}, {block_bytes}",
            f"    addi    {remaining}, {remaining}, {-block_bytes}",
            f"    bnez    {remaining}, {loop}",
        ])
    lines.extend([
        f"    j       {done}",
        f"{narrow}:",
        f"    mv      {guest}, {guest_base}",
        f"    andi    {value}, {guest}, 3",
        f"    bnez    {value}, {bytewise}",
        f"    li      {remaining}, {total_bytes // 4}",
    ])
    src, dst = (slot, guest) if is_store else (guest, slot)
    lines.extend(_emit_copy_loop(context, remaining, src, dst, value, 4))
    lines.extend([f"    j       {done}", f"{bytewise}:", f"    li      {remaining}, {total_bytes}"])
    lines.extend(_emit_copy_loop(context, remaining, src, dst, value, 1))
    encoded_width = insn.opcode.partition("e")[2].removesuffix(".v")
    element_bytes = int(encoded_width) // 8 if encoded_width else 1
    lines.extend([
        f"    j       {done}", f"{resume}:",
        f"    li      {value}, {total_bytes // element_bytes}", f"    bgeu    {remaining}, {value}, {done}",
        f"    slli    {value}, {remaining}, {element_bytes.bit_length() - 1}",
        f"    add     {guest}, {value}, {guest_base}", f"    add     {slot}, {slot}, {value}",
        f"    li      {remaining}, {total_bytes}", f"    sub     {remaining}, {remaining}, {value}",
        *_emit_copy_loop(context, remaining, src, dst, value, 1),
    ])
    lines.append(f"{done}:")
    return lines


def _build_vlm_v_lines(context) -> list[str]:
    """Load ceil(VL/8) packed mask bytes without changing the source VL."""
    insn = context.instruction
    base, _ = _parse_memory_operands(insn, expect_stride=False)
    temps = context.temp_register_allocator
    remaining, src, dst, value = (temps.alloc_gpr() for _ in range(4))
    done = context.new_label("vlm_v_done")
    lines: list[str] = []
    _emit_load_vl_from_csr(lines, vl_reg=remaining, addr_reg=remaining)
    lines.extend([
        f"    addi    {remaining}, {remaining}, 7",
        f"    srli    {remaining}, {remaining}, 3",
        f"    beqz    {remaining}, {done}",
        f"    mv      {src}, {base}",
    ])
    lines.extend(StateAccessEmitter.emit_address(dst, "t6", context.layout.get_offset(insn.operands[0])).splitlines())
    ready = f"{done}_copy"
    lines.extend([*_load_state(value, "vstart"), f"    beqz    {value}, {ready}",
                  f"    bgeu    {value}, {remaining}, {done}", f"    sub     {remaining}, {remaining}, {value}",
                  f"    add     {src}, {src}, {value}", f"    add     {dst}, {dst}, {value}", f"{ready}:"])
    lines.extend(_emit_copy_loop(context, remaining, src, dst, value, 1))
    lines.append(f"{done}:")
    return lines


def _build_narrow_memory_lines(context, *, eew: int, is_store: bool, is_strided: bool) -> list[str]:
    insn = context.instruction
    base, stride = _parse_memory_operands(insn, expect_stride=is_strided)
    size = eew // 8
    temps = context.temp_register_allocator
    remaining, guest, slot, value = (temps.alloc_gpr() for _ in range(4))
    done = context.new_label("narrow_memory_done")
    lines = [
        *_load_state(remaining, "vl"),
        f"    beqz    {remaining}, {done}",
        f"    mv      {guest}, {base}",
        *StateAccessEmitter.emit_address(slot, "t6", context.layout.get_offset(insn.operands[0])).splitlines(),
    ]
    src, dst = (slot, guest) if is_store else (guest, slot)

    def emit_lane(lane: int) -> list[str]:
        offset = lane * size
        return [
            f"    {_LOAD[size]:<7} {value}, {offset}({src})",
            f"    {_STORE[size]:<7} {value}, {offset}({dst})",
        ]

    if stride is None:
        lines.extend(_emit_lane_loop(context, remaining, ((guest, size), (slot, size)), emit_lane,
                                     scratch=value, resume_to=done))
    else:
        lines.extend(_emit_forward_loop(
            context, remaining, emit_lane(0), ((guest, stride), (slot, size)),
            mask_offset=context.layout.get_offset("v0") if uses_explicit_v0_mask(insn) else None,
            scratch=value, resume_to=done,
        ))
    lines.append(f"{done}:")
    return lines


def _build_indexed_load_lines(context, *, index_eew: int, fields: int = 1) -> list[str]:
    insn = context.instruction
    base, _ = _parse_memory_operands(insn, expect_stride=False)
    vd, _, indices = insn.operands[:3]
    index_size, size = index_eew // 8, context.state.sew // 8
    temps = context.temp_register_allocator
    remaining, value = temps.alloc_gpr(), temps.alloc_gpr()
    if fields == 1:
        destinations = (vd,)
        guest = value
    else:
        offsets = _get_segment_group_offsets(vd, context.state, context.layout, fields, size * 8)
        destinations = tuple(f"v{offset // context.layout.vreg_size}" for offset in offsets)
        guest = temps.alloc_gpr()
    registers = tuple((reg, size) for reg in destinations) + ((indices, index_size),)
    setup, steps, address = _lane_addresses(context, registers)
    values = (value, *(temps.alloc_gpr() for _ in destinations[1:]))
    done = context.new_label("indexed_load_done")

    def emit_lane(lane: int) -> list[str]:
        lines = [
            f"    {_LOAD_UNSIGNED[index_size]:<7} {value}, {address(indices, index_size, lane)}",
            f"    add     {guest}, {value}, {base}",
        ]
        lines.extend(
            f"    {_LOAD[size]:<7} {result}, {field * size}({guest})"
            for field, result in enumerate(values)
        )
        lines.extend(
            f"    {_STORE[size]:<7} {result}, {address(dest, size, lane)}"
            for dest, result in zip(destinations, values)
        )
        return lines

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        *_emit_lane_loop(context, remaining, steps, emit_lane, scratch=value, resume_to=done), f"{done}:",
    ]




# ============================================================================
# vle64.v 指令翻译 (向量加载)
# ============================================================================

def _emit_vle_v(
    insn: RVInstruction,
    state: StateTracker,
    allocator: SimulatedStateLayout,
    new_label,
    is_float: bool = False,
    sew: int = 64
) -> List[str]:
    """
    通用的向量加载翻译函数

    :param insn: 指令
    :param state: 当前向量状态
    :param allocator: 寄存器分配器
    :param new_label: 本轮标签分配函数
    :param is_float: 是否使用浮点指令
    :param sew: 元素宽度 (8/16/32/64)
    :return: 生成的汇编代码行列表
    """
    lines = []

    # 解析操作数
    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    try:
        rs1, _ = _parse_memory_operands(insn, expect_stride=False)
    except ValueError:
        raise InstructionValidationError(insn, f"Cannot parse memory operand for {insn.opcode}: {insn.op_str}")

    # 获取偏移量
    vd_offset = allocator.get_offset(vd)
    element_size = sew // 8

    # 这里不能再直接写死 `t0/t2/t3/t4/t5`：
    # - `rs1` 本身就可能是 `t3/t4/t5`；
    # - 如果继续硬编码这些寄存器为地址或数据 temp，
    #   会在块内部先把真实的 base address 覆盖掉。
    temps = TempRegisterAllocator(insn, reserved_gprs=("t6",))
    vl_reg, start_reg = temps.alloc_gpr(), temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()

    # 根据 is_float 选择加载/存储指令
    if is_float:
        load_instr = _get_float_load_instr(sew)
        store_instr = _get_float_store_instr(sew)
        data_reg = temps.alloc_fpr()
    else:
        load_instr = _get_int_load_instr(sew)
        store_instr = _get_int_store_instr(sew)
        data_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: {vd} = mem[{rs1}]")

    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)
    lines.extend(_load_state(start_reg, "vstart"))
    loop_label = new_label(insn.opcode.replace('.', '_'))
    lines.append(f"    bleu    {vl_reg}, {start_reg}, {loop_label}_end")
    lines.append(f"    mv      {element_offset_reg}, {vl_reg}")
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)
    lines.extend((f"    li      {csr_addr_reg}, {vd_offset}",
                  f"    add     {csr_addr_reg}, t6, {csr_addr_reg}",
                  f"    add     {csr_addr_reg}, {csr_addr_reg}, {element_offset_reg}",
                  f"    add     {addr_reg}, {element_offset_reg}, {rs1}"))
    masked = uses_explicit_v0_mask(insn)
    if masked:
        mask_shift = temps.alloc_gpr()
    # Preserve descending element order and the original guest access width.
    lines.extend((f"{loop_label}:", f"    addi    {vl_reg}, {vl_reg}, -1",
                  f"    addi    {csr_addr_reg}, {csr_addr_reg}, {-element_size}",
                  f"    addi    {addr_reg}, {addr_reg}, {-element_size}"))
    skip_label = (_maybe_emit_mask_skip_guard(
        lines, insn, new_label, vl_reg, element_offset_reg, mask_shift,
        f"{insn.opcode.replace('.', '_')}_mask_skip",
    ) if masked else None)
    lines.extend((f"    {load_instr:<7} {data_reg}, 0({addr_reg})",
                  f"    {store_instr:<7} {data_reg}, 0({csr_addr_reg})"))
    if skip_label:
        lines.append(f"{skip_label}:")
    lines.extend((f"    bgtu    {vl_reg}, {start_reg}, {loop_label}", f"{loop_label}_end:"))

    return lines


def _build_vle64_v_lines(context) -> list[str]:
    """
    翻译 vle64.v 指令 (向量加载, 64-bit)

    格式: vle64.v vd, (rs1), vm
    语义: for i in range(vl): vd[i] = mem[rs1 + i*8]

    :return: 生成的汇编代码行列表
    """
    # 汇编 builder 只从结构化上下文读取本轮对象；plan 保留已经验证的
    # 操作数和规格，禁止重新接受旧四参数 handler 调用。vle64 在本后端
    # 历史合同中固定使用浮点搬运 (fld/fsd，见 daxpy/ddot 集成断言)，
    # 因此显式传入参数，不继承 _emit_vle_v 的整数默认值。
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vle_v(
        insn, state, allocator, new_label, is_float=True, sew=64
    )


# ============================================================================
# vse64.v 指令翻译 (向量存储)
# ============================================================================

def _emit_vse_v(
    insn: RVInstruction,
    state: StateTracker,
    allocator: SimulatedStateLayout,
    new_label,
    is_float: bool = False,
    sew: int = 64
) -> List[str]:
    """
    通用的向量存储翻译函数

    :param insn: 指令
    :param state: 当前向量状态
    :param allocator: 寄存器分配器
    :param new_label: 本轮标签分配函数
    :param is_float: 是否使用浮点指令
    :param sew: 元素宽度 (8/16/32/64)
    :return: 生成的汇编代码行列表
    """
    lines = []

    # 解析操作数
    operands = insn.operands
    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vs3 = operands[0]
    try:
        rs1, _ = _parse_memory_operands(insn, expect_stride=False)
    except ValueError:
        raise InstructionValidationError(insn, f"Cannot parse memory operand for {insn.opcode}: {insn.op_str}")

    # 获取偏移量
    vs3_offset = allocator.get_offset(vs3)
    element_size = sew // 8

    # `vse*` 也存在同样的问题：`rs1` 完全可能是某个 `t*`，
    # 因此地址寄存器和数据寄存器都必须动态选择。
    temps = TempRegisterAllocator(insn, reserved_gprs=("t6",))
    vl_reg, start_reg = temps.alloc_gpr(), temps.alloc_gpr()
    csr_addr_reg = temps.alloc_gpr()
    element_offset_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()

    # 根据 is_float 选择加载/存储指令
    if is_float:
        load_instr = _get_float_load_instr(sew)
        store_instr = _get_float_store_instr(sew)
        data_reg = temps.alloc_fpr()
    else:
        load_instr = _get_int_load_instr(sew)
        store_instr = _get_int_store_instr(sew)
        data_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: mem[{rs1}] = {vs3}")

    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=csr_addr_reg)
    lines.extend(_load_state(start_reg, "vstart"))
    loop_label = new_label(insn.opcode.replace('.', '_'))
    lines.append(f"    bleu    {vl_reg}, {start_reg}, {loop_label}_end")
    lines.append(f"    mv      {element_offset_reg}, {vl_reg}")
    _emit_element_shift(lines, element_size, shift_reg=element_offset_reg)
    lines.extend((f"    li      {csr_addr_reg}, {vs3_offset}",
                  f"    add     {csr_addr_reg}, t6, {csr_addr_reg}",
                  f"    add     {csr_addr_reg}, {csr_addr_reg}, {element_offset_reg}",
                  f"    add     {addr_reg}, {element_offset_reg}, {rs1}"))
    masked = uses_explicit_v0_mask(insn)
    if masked:
        mask_shift = temps.alloc_gpr()
    # Preserve descending element order and the original guest access width.
    lines.extend((f"{loop_label}:", f"    addi    {vl_reg}, {vl_reg}, -1",
                  f"    addi    {csr_addr_reg}, {csr_addr_reg}, {-element_size}",
                  f"    addi    {addr_reg}, {addr_reg}, {-element_size}"))
    skip_label = (_maybe_emit_mask_skip_guard(
        lines, insn, new_label, vl_reg, element_offset_reg, mask_shift,
        f"{insn.opcode.replace('.', '_')}_mask_skip",
    ) if masked else None)
    lines.extend((f"    {load_instr:<7} {data_reg}, 0({csr_addr_reg})",
                  f"    {store_instr:<7} {data_reg}, 0({addr_reg})"))
    if skip_label:
        lines.append(f"{skip_label}:")
    lines.extend((f"    bgtu    {vl_reg}, {start_reg}, {loop_label}", f"{loop_label}_end:"))

    return lines




def _build_vse64_v_lines(context) -> list[str]:
    """
    翻译 vse64.v 指令 (向量存储, 64-bit)

    :return: 生成的汇编代码行列表
    """
    # 同 vle64：SEW=64 固定使用 fsd 写回，显式传参避免依赖默认值。
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vse_v(
        insn, state, allocator, new_label, is_float=True, sew=64
    )


# ============================================================================
# 32-bit 变体 (vle32.v / vse32.v)
# ============================================================================

def _build_narrow_load_lines(context) -> list[str]:
    """EEW is encoded by the load, independently of the current SEW."""
    eew = {"vle8.v": 8, "vle16.v": 16}[context.instruction.opcode]
    _validate_vector_groups(context, eew, ())
    return _emit_vle_v(
        context.instruction, context.state, context.layout, context.new_label, sew=eew
    )


def _build_vle32_v_lines(context) -> list[str]:
    """
    翻译 vle32.v 指令 (32-bit 整数向量加载)

    使用整数寄存器和 lw 指令（而非浮点寄存器）
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vle_v(insn, state, allocator, new_label, is_float=False, sew=32)


def _build_vse32_v_lines(context) -> list[str]:
    """
    翻译 vse32.v 指令 (32-bit 整数向量存储)

    使用整数寄存器和 sw 指令（而非浮点寄存器）
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vse_v(insn, state, allocator, new_label, is_float=False, sew=32)


# ============================================================================
# Stride 加载/存储 (vlse64.v / vsse64.v)
# ============================================================================

def _emit_vlse_v(
    insn: RVInstruction,
    state: StateTracker,
    allocator: SimulatedStateLayout,
    new_label,
    sew: int = 64
) -> List[str]:
    """
    通用的 stride 向量加载翻译函数

    格式: vlse64.v vd, (rs1), rs2
    语义: for i in range(vl): vd[i] = mem[rs1 + rs2 * i]

    QEMU vector_helper.c 语义:
        for (i = env->vstart; i < env->vl; i++) {
            addr = base + stride * i;
            vd[i] = mem[addr];
        }

    :param insn: 指令
    :param state: 当前向量状态
    :param allocator: 寄存器分配器
    :param new_label: 本轮标签分配函数
    :param sew: 元素宽度 (默认 64)
    :return: 生成的汇编代码行列表
    """
    lines = []

    # 解析操作数: vd, (rs1), rs2
    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vd = operands[0]
    try:
        rs1, rs2 = _parse_memory_operands(insn, expect_stride=True)
    except ValueError:
        raise InstructionValidationError(insn, f"Cannot parse operands for {insn.opcode}: {insn.op_str}")

    # 获取偏移量
    vd_offset = allocator.get_offset(vd)
    element_size = sew // 8
    load_instr = _get_int_load_instr(sew)

    # `vlse*` 需要额外处理 stride，因此比 unit-stride 多一个寄存器压力点。
    # 这里的关键是：
    # - 避免把 `rs1` / `rs2` 自己拿来当中间值；
    # - 同时尽量复用地址寄存器，压低 scratch 数量。
    temps = TempRegisterAllocator(insn, reserved_gprs=("t6",))
    vl_reg, start_reg = temps.alloc_gpr(), temps.alloc_gpr()
    data_reg = temps.alloc_gpr()
    index_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()

    # 生成注释
    lines.append(f"    # {insn.opcode}: {vd} = mem[{rs1} + {rs2} * i]")

    # 从 CSR 加载 vl
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=data_reg)
    lines.extend(_load_state(start_reg, "vstart"))

    # 循环体
    loop_label = new_label(insn.opcode.replace('.', '_'))
    lines.append(f"{loop_label}:")
    lines.append(f"    bleu    {vl_reg}, {start_reg}, {loop_label}_end")

    # 计算元素索引 i = t0 - 1
    lines.append(f"    addi    {index_reg}, {vl_reg}, -1")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines,
        insn=insn,
        new_label=new_label,
        element_index_reg=index_reg,
        mask_chunk_reg=addr_reg,
        shift_reg=data_reg,
        label_prefix=f"{insn.opcode.replace('.', '_')}_mask_skip",
    )

    # 计算地址: rs1 + stride * i
    # 注意: stride * i，不是元素大小 * i
    lines.append(f"    mul     {addr_reg}, {index_reg}, {rs2}    # {addr_reg} = i * stride")

    # 加载 from memory
    lines.append(f"    add     {addr_reg}, {addr_reg}, {rs1}")
    lines.append(f"    {load_instr:<7} {data_reg}, 0({addr_reg})")

    # 存储到向量寄存器 vd[i]
    lines.append(f"    li      {addr_reg}, {vd_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    # 计算向量内的字节偏移: i * element_size
    lines.append(f"    addi    {index_reg}, {vl_reg}, -1")
    _emit_element_shift(lines, element_size=element_size, shift_reg=index_reg)
    lines.append(f"    add     {addr_reg}, {addr_reg}, {index_reg}")
    lines.append(f"    {_get_int_store_instr(sew):<7} {data_reg}, 0({addr_reg})")

    # 更新循环计数器
    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")

    lines.append(f"{loop_label}_end:")

    return lines


def _emit_vsse_v(
    insn: RVInstruction,
    state: StateTracker,
    allocator: SimulatedStateLayout,
    new_label,
    sew: int = 64
) -> List[str]:
    """
    通用的 stride 向量存储翻译函数

    格式: vsse64.v vs3, (rs1), rs2
    语义: for i in range(vl): mem[rs1 + rs2 * i] = vs3[i]

    QEMU vector_helper.c 语义:
        for (i = env->vstart; i < env->vl; i++) {
            addr = base + stride * i;
            mem[addr] = vs3[i];
        }

    :param insn: 指令
    :param state: 当前向量状态
    :param allocator: 寄存器分配器
    :param new_label: 本轮标签分配函数
    :param sew: 元素宽度 (默认 64)
    :return: 生成的汇编代码行列表
    """
    lines = []

    # 解析操作数: vs3, (rs1), rs2
    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vs3 = operands[0]
    try:
        rs1, rs2 = _parse_memory_operands(insn, expect_stride=True)
    except ValueError:
        raise InstructionValidationError(insn, f"Cannot parse operands for {insn.opcode}: {insn.op_str}")

    # 获取偏移量
    vs3_offset = allocator.get_offset(vs3)
    element_size = sew // 8
    load_instr = _get_int_load_instr(sew)
    store_instr = _get_int_store_instr(sew)

    # `vsse*` 的风险点与 `vlse*` 相同：
    # - base / stride 很可能落在 `t*`；
    # - 如果内部继续硬编码 `t3/t4/t5`，就会破坏原始语义寄存器。
    temps = TempRegisterAllocator(insn, reserved_gprs=("t6",))
    vl_reg, start_reg = temps.alloc_gpr(), temps.alloc_gpr()
    data_reg = temps.alloc_gpr()
    index_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()

    # 生成注释
    lines.append(f"    # {insn.opcode}: mem[{rs1} + {rs2} * i] = {vs3}")

    # 从 CSR 加载 vl
    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=data_reg)
    lines.extend(_load_state(start_reg, "vstart"))

    # 循环体
    loop_label = new_label(insn.opcode.replace('.', '_'))
    lines.append(f"{loop_label}:")
    lines.append(f"    bleu    {vl_reg}, {start_reg}, {loop_label}_end")

    # 计算元素索引
    lines.append(f"    addi    {index_reg}, {vl_reg}, -1")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines,
        insn=insn,
        new_label=new_label,
        element_index_reg=index_reg,
        mask_chunk_reg=addr_reg,
        shift_reg=data_reg,
        label_prefix=f"{insn.opcode.replace('.', '_')}_mask_skip",
    )

    # 从向量寄存器 vs3[i] 加载
    lines.append(f"    li      {addr_reg}, {vs3_offset}")
    lines.append(f"    add     {addr_reg}, t6, {addr_reg}")
    # 计算向量内的字节偏移
    lines.append(f"    mv      {data_reg}, {index_reg}")
    _emit_element_shift(lines, element_size=element_size, shift_reg=data_reg)
    lines.append(f"    add     {addr_reg}, {addr_reg}, {data_reg}")
    lines.append(f"    {load_instr:<7} {data_reg}, 0({addr_reg})    # {data_reg} = vs3[i]")

    # 计算内存地址: rs1 + stride * i
    lines.append(f"    mul     {addr_reg}, {index_reg}, {rs2}    # {addr_reg} = i * stride")
    lines.append(f"    add     {addr_reg}, {addr_reg}, {rs1}")

    # 存储到内存
    lines.append(f"    {store_instr:<7} {data_reg}, 0({addr_reg})")

    # 更新循环计数器
    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")

    lines.append(f"{loop_label}_end:")

    return lines


def _build_vlse64_v_lines(context) -> list[str]:
    """
    翻译 vlse64.v 指令 (带步长的向量加载, 64-bit)

    格式: vlse64.v vd, (rs1), rs2
    语义: for i in range(vl): vd[i] = mem[rs1 + rs2 * i]
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vlse_v(insn, state, allocator, new_label, sew=64)


def _build_vsse64_v_lines(context) -> list[str]:
    """
    翻译 vsse64.v 指令 (带步长的向量存储, 64-bit)

    格式: vsse64.v vs3, (rs1), rs2
    语义: for i in range(vl): mem[rs1 + rs2 * i] = vs3[i]
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vsse_v(insn, state, allocator, new_label, sew=64)


def _build_vlse32_v_lines(context) -> list[str]:
    """
    翻译 vlse32.v 指令 (带步长的向量加载, 32-bit)

    格式: vlse32.v vd, (rs1), rs2
    语义: for i in range(vl): vd[i] = mem[rs1 + rs2 * i]
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vlse_v(insn, state, allocator, new_label, sew=32)


def _build_vsse32_v_lines(context) -> list[str]:
    """
    翻译 vsse32.v 指令 (带步长的向量存储, 32-bit)

    格式: vsse32.v vs3, (rs1), rs2
    语义: for i in range(vl): mem[rs1 + rs2 * i] = vs3[i]
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vsse_v(insn, state, allocator, new_label, sew=32)


# ============================================================================
# Segmented load/store
# ============================================================================

def _build_segment_lines(context, *, eew: int, fields: int, is_strided: bool, is_store: bool = False) -> list[str]:
    insn = context.instruction
    vd = insn.operands[0]
    rs1, rs2 = _parse_memory_operands(insn, expect_stride=is_strided)
    offsets = _get_segment_group_offsets(vd, context.state, context.layout, fields, eew)
    size = eew // 8
    load = _get_int_load_instr(eew)
    store = _get_int_store_instr(eew)
    temps = context.temp_register_allocator
    remaining, src, dst, value = (temps.alloc_gpr() for _ in range(4))
    done = context.new_label(f"{insn.opcode.replace('.', '_')}_done")
    mask_offset = context.layout.get_offset("v0") if uses_explicit_v0_mask(insn) else None

    operation = "store" if is_store else "load"
    lines = [f"    # {insn.opcode}: segmented {operation} {vd} (NF={fields})"]
    _emit_load_vl_from_csr(lines, vl_reg=remaining, addr_reg=remaining)
    lines.append(f"    beqz    {remaining}, {done}")
    lines.append(f"    mv      {src}, {rs1}")
    lines.extend(StateAccessEmitter.emit_address(dst, "t6", offsets[0]).splitlines())

    def emit_lane(lane: int) -> list[str]:
        active = []
        for field, offset in enumerate(offsets):
            guest = f"{(lane * fields + field) * size}({src})"
            vector = f"{offset - offsets[0] + lane * size}({dst})"
            source, target = (vector, guest) if is_store else (guest, vector)
            active.extend([
                f"    {load:<7} {value}, {source}",
                f"    {store:<7} {value}, {target}",
            ])
        return active

    compact = (eew, fields, is_store) in {(8, 4, False), (32, 8, True)}
    if rs2 is None and compact and mask_offset is None:
        # Use the end pointer instead of decrementing a second loop counter.
        loop = context.new_label(insn.opcode.replace(".", "_"))
        lines.extend(_resume_unmasked(context, remaining, ((src, fields * size), (dst, size)), value, done))
        _emit_element_shift(lines, element_size=size, shift_reg=remaining)
        lines.extend([
            f"    add     {remaining}, {dst}, {remaining}",
            f"{loop}:", *emit_lane(0),
            f"    addi    {src}, {src}, {fields * size}",
            f"    addi    {dst}, {dst}, {size}",
            f"    bne     {dst}, {remaining}, {loop}",
        ])
    elif fields == 3 and rs2 is None:
        lines.extend(_emit_lane_loop(
            context, remaining, ((src, fields * size), (dst, size)), emit_lane, scratch=value, resume_to=done,
        ))
    else:
        src_step = rs2 if rs2 is not None else fields * size
        lines.extend(_emit_forward_loop(
            context, remaining, emit_lane(0), ((src, src_step), (dst, size)),
            mask_offset=mask_offset, scratch=value, resume_to=done,
        ))
    lines.append(f"{done}:")
    return lines


def _emit_vsseg2_v(
    insn: RVInstruction,
    state: StateTracker,
    allocator: SimulatedStateLayout,
    new_label,
    sew: int,
    is_strided: bool
) -> List[str]:
    """
    通用的 `segment count = 2` 向量存储翻译函数。

    分段存储：
    - 从两个相邻向量寄存器组中分别取出 element `i`
    - 再写回到目标 memory tuple 的 `k=0/1` 位置。
    """
    lines = []
    operands = insn.operands

    if len(operands) < 2:
        raise InstructionValidationError(insn, f"Invalid operands for {insn.opcode}: {insn.op_str}")

    vs3 = operands[0]

    rs1, rs2 = _parse_memory_operands(insn, expect_stride=is_strided)
    segment_offsets = _get_segment_group_offsets(vs3, state, allocator, segment_count=2, eew=sew)

    element_size = sew // 8
    tuple_size = element_size * 2
    load_instr = _get_int_load_instr(sew)
    store_instr = _get_int_store_instr(sew)

    # segmented store 的寄存器压力略高，但仍然可以通过复用 temp 保持在一个较小集合内。
    temps = TempRegisterAllocator(insn, reserved_gprs=("t6",))
    vl_reg, start_reg = temps.alloc_gpr(), temps.alloc_gpr()
    index_reg = temps.alloc_gpr()
    temp_reg = temps.alloc_gpr()
    addr_reg = temps.alloc_gpr()

    lines.append(f"    # {insn.opcode}: segmented store <- {vs3} (NF=2)")
    if is_strided:
        lines.append(f"    # 地址语义: mem[{rs1} + i * {rs2} + k * {element_size}]")
    else:
        lines.append(f"    # 地址语义: mem[{rs1} + i * {tuple_size} + k * {element_size}]")
    lines.append("    # segment 0 / segment 1 分别从相邻的两个向量寄存器组取值")

    _emit_load_vl_from_csr(lines, vl_reg=vl_reg, addr_reg=temp_reg)
    lines.extend(_load_state(start_reg, "vstart"))

    loop_label = new_label(insn.opcode.replace('.', '_'))
    lines.append(f"{loop_label}:")
    lines.append(f"    bleu    {vl_reg}, {start_reg}, {loop_label}_end")

    lines.append(f"    addi    {index_reg}, {vl_reg}, -1          # {index_reg} = i")
    skip_label = _maybe_emit_mask_skip_guard(
        lines=lines,
        insn=insn,
        new_label=new_label,
        element_index_reg=index_reg,
        mask_chunk_reg=addr_reg,
        shift_reg=temp_reg,
        label_prefix=f"{insn.opcode.replace('.', '_')}_mask_skip",
    )

    if is_strided:
        lines.append(f"    mul     {temp_reg}, {index_reg}, {rs2}       # {temp_reg} = i * stride")
    else:
        lines.append(f"    li      {temp_reg}, {tuple_size}")
        lines.append(f"    mul     {temp_reg}, {index_reg}, {temp_reg}          # {temp_reg} = i * tuple_size")
    lines.append(f"    add     {addr_reg}, {temp_reg}, {rs1}       # {addr_reg} = 当前 tuple 的基地址")

    lines.append(f"    addi    {index_reg}, {vl_reg}, -1")
    _emit_element_shift(lines, element_size=element_size, shift_reg=index_reg)
    lines.append(f"    li      {temp_reg}, {segment_offsets[0]}")
    lines.append(f"    add     {temp_reg}, t6, {temp_reg}")
    lines.append(f"    add     {temp_reg}, {temp_reg}, {index_reg}")
    lines.append(f"    {load_instr:<7} {temp_reg}, 0({temp_reg})   # 读取 segment 0")
    lines.append(f"    {store_instr:<7} {temp_reg}, 0({addr_reg})")

    lines.append(f"    addi    {index_reg}, {vl_reg}, -1")
    _emit_element_shift(lines, element_size=element_size, shift_reg=index_reg)
    lines.append(f"    li      {temp_reg}, {segment_offsets[1]}")
    lines.append(f"    add     {temp_reg}, t6, {temp_reg}")
    lines.append(f"    add     {temp_reg}, {temp_reg}, {index_reg}")
    lines.append(f"    {load_instr:<7} {temp_reg}, 0({temp_reg})   # 读取 segment 1")
    lines.append(f"    {store_instr:<7} {temp_reg}, {element_size}({addr_reg})")

    if skip_label is not None:
        lines.append(f"{skip_label}:")
    lines.append(f"    addi    {vl_reg}, {vl_reg}, -1")
    lines.append(f"    j       {loop_label}")
    lines.append(f"{loop_label}_end:")

    return lines


def _build_vsseg2e32_v_lines(context) -> list[str]:
    """翻译 `vsseg2e32.v` 指令。"""
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vsseg2_v(insn, state, allocator, new_label, sew=32, is_strided=False)


def _build_vssseg2e32_v_lines(context) -> list[str]:
    """翻译 `vssseg2e32.v` 指令。"""
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vsseg2_v(insn, state, allocator, new_label, sew=32, is_strided=True)


def _build_vsseg2e64_v_lines(context) -> list[str]:
    """翻译 `vsseg2e64.v` 指令。"""
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vsseg2_v(insn, state, allocator, new_label, sew=64, is_strided=False)


def _build_vssseg2e64_v_lines(context) -> list[str]:
    """翻译 `vssseg2e64.v` 指令。"""
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    return _emit_vsseg2_v(insn, state, allocator, new_label, sew=64, is_strided=True)
