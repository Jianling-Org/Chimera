"""RVV256→RVV1024 过渡路径的源端配置指令翻译。

本模块处理的不是目标 RVV1024 硬件的 ``vset*``，而是迁移前
RVV256 客体所观察到的配置状态：

* 源端 VLENB 固定为 32（即 VLEN=256 bit）；
* ``vl``、``vtype`` 仍保存在既有 ``simulated_cpu_state`` 的 CSR 区；
* 后续向量 handler 会依据这些源端 CSR 把紧凑的 32B 物理寄存器状态
  Pack 到 RVV1024 临时寄存器中执行。

因此本模块绝不能执行一个“目标机 VLEN=128B”的 ``vsetvli`` 来计算客体
``vl``。它只生成普通 RV64 标量代码，严格以源端 32B VLEN 计算 VLMAX。
"""

from __future__ import annotations

from typing import List

from riscv.frontend.literals import parse_integer_literal
from riscv.extensions.rvv.translation.contracts import InstructionValidationError
from riscv.extensions.rvv.runtime.access import STATE_BASE_MARKER, emit_clear_vstart
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition.entry import TransitionContext
from riscv.extensions.rvv.backends.rvv1024_transition.cache import update_vl, set_typed_vl, restore_typed_vl

from riscv.extensions.rvv.translation.vtype_decode import emit_vlmax_from_vtype

from riscv.extensions.rvv.backends.rvv1024_transition.operands import _validate_source_profile, SUPPORTED_SEW, SUPPORTED_LMUL


# 本后端一期的输入合同。目标硬件 VLENB=128 的检查由入口 guard 负责；
# 这里仅定义客体可见的源端 VLENB，避免误把目标机宽度混入源语义计算。
from riscv.extensions.rvv.backends.rvv1024_transition.state_view import (
    SOURCE_VLENB, CSR_OFFSETS, emit_csr_address, emit_load_csr, emit_store_csr,
)


def _cache_vl(lines, context, value, address=None):
    if isinstance(context, TransitionContext) and context.entry_ready and context.cache_enabled:
        update_vl(lines, value)
        if context.instruction.opcode == "vsetvl":
            restore_typed_vl(lines, value, address)
        else:
            set_typed_vl(lines, value, context.state.sew)


def _snapshot_state(state: StateTracker) -> tuple:
    """保存静态状态，保证拒绝配置时不会污染后续指令的翻译判断。"""
    return (
        state.sew,
        state.lmul,
        state.vl,
        state.vtype,
        state.vta,
        state.vma,
        state.config_str,
    )


def _restore_state(state: StateTracker, snapshot: tuple) -> None:
    """恢复 ``_snapshot_state`` 保存的翻译期静态状态。"""
    (
        state.sew,
        state.lmul,
        state.vl,
        state.vtype,
        state.vta,
        state.vma,
        state.config_str,
    ) = snapshot


def _build_vsetvli_lines(context) -> list[str]:
    """翻译源 RVV256 ``vsetvli``，并仅更新模拟 CSR。

    语义遵循 RVV 规范的三种 AVL 形式：

    * ``rs1 != x0``：``vl = min(rs1, VLMAX)``；
    * ``rs1 == x0, rd != x0``：``vl = VLMAX``；
    * ``rs1 == x0, rd == x0``：保持 VL，且只有新旧 VLMAX 相同才合法。

    ``state`` 必须由新入口以 ``StateTracker(vlenb=32)`` 构造。实际硬件
    RVV1024 的临时配置由后续算术/访存 handler 在 Pack 后另行设置。
    """
    insn = context.instruction
    state = context.state
    new_label = context.new_label
    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(
            insn, f"invalid operands for vsetvli: {insn.op_str}"
        )

    _validate_source_profile(state, insn)

    rd = str(operands[0]).strip()
    rs1 = str(operands[1]).strip()
    rd_is_zero = rd in ("zero", "x0")
    rs1_is_zero = rs1 in ("zero", "x0")

    preferred_vtype = state.get_vtype_value() & ~0xc0
    snapshot = _snapshot_state(state)
    state.update(insn)
    try:
        _validate_source_profile(state, insn)
    except InstructionValidationError:
        _restore_state(state, snapshot)
        raise

    vlmax = state.get_vlmax()
    vtype_value = state.get_vtype_value()
    lines: List[str] = [
        f"    # 源 RVV256 vsetvli: {insn.op_str} (VLMAX={vlmax})",
    ]
    warm_preserving = (isinstance(context, TransitionContext) and context.entry_ready
                       and rs1_is_zero and rd_is_zero)

    try:
        temps = context.temp_register_allocator
        value_reg = temps.alloc_gpr()
        result_reg = value_reg
        addr_reg = "t6" if warm_preserving else temps.alloc_gpr()

        # x0,x0 是唯一需要读取旧 vtype 的情况。此时 VLMAX 由运行时旧值
        # 推导，不能以翻译期静态状态替代，否则跨 CFG 入口会误判。
        if rs1_is_zero and rd_is_zero:
            old_vtype = value_reg
            invalid_label = new_label("vsetvli_x0_x0_invalid_vlmax")
            check_done_label = new_label("vsetvli_x0_x0_check_done")
            if warm_preserving:
                lines.extend((f"    li      {value_reg}, {CSR_OFFSETS['vstart']:#x}",
                              f"    add     t6, t6, {value_reg}  # {STATE_BASE_MARKER}",
                              f"    ld      {old_vtype}, {CSR_OFFSETS['vtype'] - CSR_OFFSETS['vstart']}(t6)"))
            else:
                emit_load_csr(lines, old_vtype, addr_reg, "vtype")
            # Keep vill and reserved bits in the comparison; only ta/ma are irrelevant.
            lines.append(f"    andi    {old_vtype}, {old_vtype}, -193")
            matching_vtypes = []
            for candidate_sew in sorted(SUPPORTED_SEW):
                for candidate_lmul in sorted(SUPPORTED_LMUL):
                    candidate = StateTracker(vlenb=SOURCE_VLENB)
                    candidate.sew, candidate.lmul = candidate_sew, candidate_lmul
                    candidate.vta = candidate.vma = 0
                    if candidate.get_vlmax() == vlmax:
                        matching_vtypes.append(candidate.get_vtype_value())
            # The linear state is only a branch-order hint; every legal runtime value remains checked.
            matching_vtypes.sort(key=lambda value: value != preferred_vtype)
            previous = 0
            for value in matching_vtypes:
                # Each failed comparison leaves old_vtype XOR value, while
                # addr_reg retains the CSR page for the following commit.
                if value != previous:
                    lines.append(f"    xori    {old_vtype}, {old_vtype}, {previous ^ value}")
                lines.append(f"    beqz    {old_vtype}, {check_done_label}")
                previous = value
            lines.append(f"{invalid_label}:")
            lines.append("    ebreak                              # Reserved x0,x0 configuration")
            lines.append(f"{check_done_label}:")

        # 每种合法 AVL 形式都更新 vtype；保留源端 ta/ma 位，不能把目标临时
        # 执行采用的 tu,mu 策略写回为客体可见的 vtype。
        if not warm_preserving:
            if not (rs1_is_zero and rd_is_zero):
                emit_csr_address(lines, addr_reg, "vstart")
            lines.append(f"    sd      zero, 0({addr_reg})              # CSR.vstart = 0 after vset")
        lines.append(f"    li      {value_reg}, {vtype_value:#x}       # 源 CSR.vtype")
        vtype_offset = CSR_OFFSETS["vtype"] - CSR_OFFSETS["vstart"]
        lines.append(f"    sd      {value_reg}, {vtype_offset}({addr_reg})       # 源 CSR.vtype")

        if rs1_is_zero and rd_is_zero:
            lines.append("    # rs1=x0 且 rd=x0：CSR.vl 保持原值")
            if warm_preserving and context.cache_enabled:
                set_typed_vl(lines, "zero", state.sew)
        elif rs1_is_zero:
            lines.append(f"    li      {result_reg}, {vlmax}           # VL = VLMAX")
            vl_offset = CSR_OFFSETS["vl"] - CSR_OFFSETS["vstart"]
            lines.append(f"    sd      {result_reg}, {vl_offset}({addr_reg})       # 源 CSR.vl")
            _cache_vl(lines, context, result_reg)
            lines.append(f"    mv      {rd}, {result_reg}              # rd = VL")
        else:
            skip_label = new_label("vsetvli_min_done")
            lines.append(f"    li      {value_reg}, {vlmax}            # VLMAX")
            lines.append(f"    bltu    {value_reg}, {rs1}, {skip_label}")
            lines.append(f"    mv      {result_reg}, {rs1}")
            lines.append(f"{skip_label}:")
            vl_offset = CSR_OFFSETS["vl"] - CSR_OFFSETS["vstart"]
            lines.append(f"    sd      {result_reg}, {vl_offset}({addr_reg})       # 源 CSR.vl")
            _cache_vl(lines, context, result_reg)
            if not rd_is_zero:
                lines.append(f"    mv      {rd}, {result_reg}              # rd = VL")
    except ValueError as error:
        _restore_state(state, snapshot)
        raise InstructionValidationError(
            insn, f"vsetvli 临时寄存器不足: {error}: {insn.op_str}"
        ) from error

    lines.append("")
    return lines


def _build_vsetivli_lines(context) -> list[str]:
    """翻译源 RVV256 ``vsetivli``，以 5-bit AVL 立即数设置模拟 ``vl``。"""
    insn = context.instruction
    state = context.state
    new_label = context.new_label
    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(
            insn, f"invalid operands for vsetivli: {insn.op_str}"
        )

    _validate_source_profile(state, insn)

    rd = str(operands[0]).strip()
    uimm_text = str(operands[1]).strip()
    rd_is_zero = rd in ("zero", "x0")
    try:
        uimm = parse_integer_literal(uimm_text)
    except ValueError as error:
        raise InstructionValidationError(
            insn, f"invalid uimm for vsetivli: {insn.op_str}"
        ) from error
    if not 0 <= uimm <= 31:
        raise InstructionValidationError(
            insn, f"vsetivli uimm out of range (0..31): {insn.op_str}"
        )

    snapshot = _snapshot_state(state)
    state.update(insn)
    try:
        _validate_source_profile(state, insn)
    except InstructionValidationError:
        _restore_state(state, snapshot)
        raise

    vlmax = state.get_vlmax()
    vtype_value = state.get_vtype_value()
    lines: List[str] = [
        f"    # 源 RVV256 vsetivli: {insn.op_str} (uimm={uimm}, VLMAX={vlmax})",
    ]

    try:
        temps = context.temp_register_allocator
        value_reg = temps.alloc_gpr()
        result_reg = value_reg
        addr_reg = temps.alloc_gpr()

        emit_csr_address(lines, addr_reg, "vstart")
        lines.append(f"    sd      zero, 0({addr_reg})              # CSR.vstart = 0 after vset")
        lines.append(f"    li      {value_reg}, {vtype_value:#x}       # 源 CSR.vtype")
        vtype_offset = CSR_OFFSETS["vtype"] - CSR_OFFSETS["vstart"]
        lines.append(f"    sd      {value_reg}, {vtype_offset}({addr_reg})       # 源 CSR.vtype")

        lines.append(f"    li      {result_reg}, {min(uimm, vlmax)}           # VL = min(uimm, VLMAX)")
        vl_offset = CSR_OFFSETS["vl"] - CSR_OFFSETS["vstart"]
        lines.append(f"    sd      {result_reg}, {vl_offset}({addr_reg})       # 源 CSR.vl")
        _cache_vl(lines, context, result_reg)
        if not rd_is_zero:
            lines.append(f"    mv      {rd}, {result_reg}              # rd = VL")
    except ValueError as error:
        _restore_state(state, snapshot)
        raise InstructionValidationError(
            insn, f"vsetivli 临时寄存器不足: {error}: {insn.op_str}"
        ) from error

    lines.append("")
    return lines


def _build_vsetvl_lines(context) -> list[str]:
    """翻译动态 vtype 的源 RVV256 ``vsetvl``。

    ``rs2`` 的 vtype 仅在运行时可知，因而此处必须由标量代码提取
    ``vsew``/``vlmul`` 并以 32B 源 VLEN 计算 VLMAX。非法 vtype 按架构
    语义在模拟状态中写入 ``vill`` 和 ``vl=0``，并向非零 ``rd`` 返回零。
    """
    insn = context.instruction
    state = context.state
    new_label = context.new_label
    operands = insn.operands
    if len(operands) < 3:
        raise InstructionValidationError(
            insn, f"invalid operands for vsetvl: {insn.op_str}"
        )

    _validate_source_profile(state, insn)

    rd = str(operands[0]).strip()
    rs1 = str(operands[1]).strip()
    rs2 = str(operands[2]).strip()
    rd_is_zero = rd in ("zero", "x0")
    rs1_is_zero = rs1 in ("zero", "x0")
    keep_vl = rd_is_zero and rs1_is_zero

    snapshot = _snapshot_state(state)
    state.update(insn)
    lines: List[str] = [
        f"    # 源 RVV256 vsetvl: {insn.op_str} (运行时 vtype={rs2})",
    ]

    try:
        temps = context.temp_register_allocator
        sew_or_vl = temps.alloc_gpr()
        addr_reg = temps.alloc_gpr()
        lmul_reg = temps.alloc_gpr()
        vlmax_reg = temps.alloc_gpr()
        tmp_reg = temps.alloc_gpr()
        old_vtype = temps.alloc_gpr() if keep_vl else None
        old_vlmax = temps.alloc_gpr() if keep_vl else None

        invalid_label = new_label("vsetvl_invalid_vtype")
        done_label = new_label("vsetvl_done")

        # x0,x0 形式要求旧、新 vtype 的 VLMAX 相同；先读取旧 vtype，避免
        # 后续提前写入 rs2 而破坏检查对象。
        if keep_vl:
            assert old_vtype is not None and old_vlmax is not None
            emit_load_csr(lines, old_vtype, addr_reg, "vtype")
            emit_vlmax_from_vtype(lines, source_vlenb=SOURCE_VLENB, vtype_reg=old_vtype, out_reg=old_vlmax, sew_reg=sew_or_vl, base_reg=addr_reg, lmul_reg=lmul_reg, tmp_reg=tmp_reg, invalid_label=invalid_label, new_label=new_label, prefix="vsetvl_old_vlmax")

        lines.append(f"    bltz    {rs2}, {invalid_label}              # 输入 vtype 的 vill 置位")
        # 保留高位同样属于非法 vtype。不能只读取低 8 位再继续计算 VLMAX，
        # 因为那会让损坏的 rs2 值以“看似 e8,m1”的方式泄漏进迁移状态。
        lines.append(f"    srli    {tmp_reg}, {rs2}, 8")
        lines.append(f"    bnez    {tmp_reg}, {invalid_label}          # 输入 vtype 保留位非零")
        lines.append(f"    srli    {sew_or_vl}, {rs2}, 3")
        lines.append(f"    andi    {sew_or_vl}, {sew_or_vl}, 7        # vsew")
        lines.append(f"    li      {tmp_reg}, 3")
        lines.append(f"    bltu    {tmp_reg}, {sew_or_vl}, {invalid_label}  # e128+ 暂不支持")
        lines.append(f"    andi    {lmul_reg}, {rs2}, 7               # vlmul")
        lines.append(f"    li      {tmp_reg}, 4")
        lines.append(f"    beq     {lmul_reg}, {tmp_reg}, {invalid_label}  # 保留 vlmul")

        # vtype 是客体可见的 CSR，保留 rs2 中原始 ta/ma 位；目标临时 vtype
        # 由具体向量 handler 另行设置为 tu,mu，不能污染这里的值。
        emit_store_csr(lines, rs2, addr_reg, "vtype")

        lines.append(f"    li      {addr_reg}, {SOURCE_VLENB}")
        lines.append(
            f"    srl     {addr_reg}, {addr_reg}, {sew_or_vl}  # RVV256 m1 VLMAX 基数"
        )
        frac_label = new_label("vsetvl_fractional_lmul")
        vlmax_done_label = new_label("vsetvl_vlmax_done")
        lines.append(f"    andi    {tmp_reg}, {lmul_reg}, 4")
        lines.append(f"    bnez    {tmp_reg}, {frac_label}")
        lines.append(f"    sll     {vlmax_reg}, {addr_reg}, {lmul_reg}")
        lines.append(f"    j       {vlmax_done_label}")
        lines.append(f"{frac_label}:")
        lines.append(f"    li      {tmp_reg}, 8")
        lines.append(f"    sub     {tmp_reg}, {tmp_reg}, {lmul_reg}")
        lines.append(f"    srl     {vlmax_reg}, {addr_reg}, {tmp_reg}")
        lines.append(f"{vlmax_done_label}:")

        if keep_vl:
            assert old_vlmax is not None
            lines.append(f"    bne     {old_vlmax}, {vlmax_reg}, {invalid_label}")

        if keep_vl:
            emit_load_csr(lines, sew_or_vl, addr_reg, "vl")
        elif rs1_is_zero:
            lines.append(f"    mv      {sew_or_vl}, {vlmax_reg}            # VL = VLMAX")
        else:
            min_done_label = new_label("vsetvl_min_done")
            lines.append(f"    mv      {sew_or_vl}, {vlmax_reg}")
            lines.append(f"    bltu    {vlmax_reg}, {rs1}, {min_done_label}")
            lines.append(f"    mv      {sew_or_vl}, {rs1}")
            lines.append(f"{min_done_label}:")

        if not keep_vl:
            emit_store_csr(lines, sew_or_vl, addr_reg, "vl")
        emit_clear_vstart(lines, addr_reg)
        _cache_vl(lines, context, sew_or_vl, addr_reg)
        if not rd_is_zero:
            lines.append(f"    mv      {rd}, {sew_or_vl}              # rd = VL")

        lines.append(f"    j       {done_label}")
        lines.append(f"{invalid_label}:")
        lines.append(f"    li      {tmp_reg}, 1")
        lines.append(f"    slli    {tmp_reg}, {tmp_reg}, 63         # RV64 vill")
        emit_store_csr(lines, tmp_reg, addr_reg, "vtype")
        lines.append(f"    li      {sew_or_vl}, 0")
        emit_store_csr(lines, sew_or_vl, addr_reg, "vl")
        emit_clear_vstart(lines, addr_reg)
        _cache_vl(lines, context, sew_or_vl, addr_reg)
        if not rd_is_zero:
            lines.append(f"    mv      {rd}, {sew_or_vl}")
        lines.append(f"{done_label}:")
    except ValueError as error:
        _restore_state(state, snapshot)
        raise InstructionValidationError(
            insn, f"vsetvl 临时寄存器不足: {error}: {insn.op_str}"
        ) from error

    return lines
