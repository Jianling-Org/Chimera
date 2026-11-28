# src/riscv/extensions/rvv/backends/rvv256/handlers/config.py
"""256-bit RVV 模式配置指令 handler"""

from riscv.frontend.literals import parse_integer_literal
from riscv.extensions.rvv.analysis.model import LEGAL_LMULS
from riscv.frontend.model import RVInstruction
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv256.entry import RVV256Context
from riscv.extensions.rvv.translation.contracts import InstructionValidationError
from riscv.extensions.rvv.runtime.layout import CSR_OFFSETS
from riscv.extensions.rvv.runtime.access import emit_clear_vstart
from riscv.extensions.rvv.translation.vtype_decode import emit_vlmax_from_vtype

def _snapshot_state(state: StateTracker) -> tuple:
    """Keep config handlers from mutating StateTracker when they reject input."""
    return (
        state.sew, state.lmul, state.vl, state.vtype,
        state.vta, state.vma, state.config_str,
    )


def _restore_state(state: StateTracker, snapshot: tuple) -> None:
    (
        state.sew, state.lmul, state.vl, state.vtype,
        state.vta, state.vma, state.config_str,
    ) = snapshot


def _validate_backend_vtype(state: StateTracker, insn: RVInstruction) -> str | None:
    """返回静态 vtype 的结构化诊断正文，不生成汇编注释。"""
    if state.sew not in (8, 16, 32, 64):
        return f"RVV256 backend supports SEW=8/16/32/64 only: {insn.op_str}"
    if state.lmul not in LEGAL_LMULS:
        return f"Invalid LMUL for RVV256 backend: {insn.op_str}"
    return None



def _build_static_config(context, *, immediate):
    insn, state = context.instruction, context.state
    rd, avl = insn.operands[:2]
    rd_zero = rd in {"zero", "x0"}
    avl_zero = not immediate and avl in {"zero", "x0"}
    preserving = rd_zero and avl_zero
    snapshot = _snapshot_state(state)
    state.update(insn)
    error = _validate_backend_vtype(state, insn)
    if error is not None:
        _restore_state(state, snapshot)
        raise InstructionValidationError(insn, error)
    vlmax, vtype = state.get_vlmax(), state.get_vtype_value()
    vl_offset = CSR_OFFSETS["vl"] - CSR_OFFSETS["vstart"]
    type_offset = CSR_OFFSETS["vtype"] - CSR_OFFSETS["vstart"]
    temps = context.temp_register_allocator
    value, address = temps.alloc_gpr(), temps.alloc_gpr()
    lines = [f"    # {insn.opcode} {insn.op_str} (256-bit mode, VLMAX={vlmax})",
             f"    li      {address}, {CSR_OFFSETS['vstart']:#x}",
             f"    add     {address}, t6, {address}"]
    if preserving:
        valid = context.new_label("vsetvli_x0_x0_valid")
        lines.extend((f"    ld      {value}, {type_offset}({address})",
                      f"    andi    {value}, {value}, -193"))
        # Only ta/ma are ignored. Equality retains vill and reserved-bit rejection.
        previous = 0
        for sew in (8, 16, 32, 64):
            for lmul in LEGAL_LMULS:
                if int(context.layout.vlenb * 8 * lmul / sew) != vlmax:
                    continue
                trial = StateTracker(vlenb=context.layout.vlenb)
                trial.apply_init_vtype(f"sew={sew},lmul={lmul:g},tu,mu")
                expected = trial.get_vtype_value()
                lines.extend((f"    xori    {value}, {value}, {previous ^ expected}",
                              f"    beqz    {value}, {valid}"))
                previous = expected
        lines.extend(("    ebreak", f"{valid}:"))
    if not (isinstance(context, RVV256Context) and context.entry_ready):
        lines.append(f"    sd      zero, 0({address})")
    lines.extend((f"    li      {value}, {vtype}",
                  f"    sd      {value}, {type_offset}({address})"))
    if not preserving:
        if immediate:
            requested = parse_integer_literal(avl)
            if not 0 <= requested <= 31:
                raise InstructionValidationError(insn, f"vsetivli uimm out of range: {avl}")
            lines.append(f"    li      {value}, {min(requested, vlmax)}")
        else:
            lines.append(f"    li      {value}, {vlmax}")
            if not avl_zero:
                done = context.new_label("vsetvli_min_done")
                lines.extend((f"    bltu    {value}, {avl}, {done}",
                              f"    mv      {value}, {avl}", f"{done}:"))
        lines.append(f"    sd      {value}, {vl_offset}({address})")
        if not rd_zero:
            lines.append(f"    mv      {rd}, {value}")
    return lines


def _build_vsetvli_lines(context):
    return _build_static_config(context, immediate=False)


def _build_vsetivli_lines(context):
    return _build_static_config(context, immediate=True)


def _build_vsetvl_lines(context) -> list[str]:
    """
    翻译 vsetvl 指令 (vtype 来自 rs2，运行时动态确定)

    格式: vsetvl rd, rs1, rs2
    语义:
        rs2 保存 vtype CSR 值 (编码 SEW/LMUL/VTA/VMA)
        1. rs1 != x0: vl = min(rs1, VLMAX), rd = vl
        2. rs1 == x0 && rd != x0: vl = VLMAX, rd = vl
        3. rs1 == x0 && rd == x0: 保持 vl 不变，仅更新 vtype
        rd = VL

    运行时计算流程:
        1. 从 rs2 提取 sew_enc[5:3], lmul_enc[2:0]
        2. VLMAX_1024 = (1024 * LMUL) / SEW
        3. VL = min(AVL, VLMAX)、VLMAX，或在 rs1=x0/rd=x0 时保持不变
        4. 写入 simulated_cpu_state (vl @ 0x1020, vtype @ 0x1028)
    :return: 生成的汇编代码行列表
    """
    insn = context.instruction
    state = context.state
    allocator = context.layout
    new_label = context.new_label
    lines = []
    operands = insn.operands

    if len(operands) < 3:
        raise InstructionValidationError(insn, f"Invalid operands for vsetvl: {insn.op_str}")

    rd = operands[0]
    rs1 = operands[1]
    rs2 = operands[2]

    state.update(insn)

    rd_is_zero = (rd == 'zero' or rd == 'x0')
    rs1_is_zero = (rs1 == 'zero' or rs1 == 'x0')
    keep_vl = rs1_is_zero and rd_is_zero

    vl_offset = CSR_OFFSETS['vl']
    vtype_offset = CSR_OFFSETS['vtype']

    # 临时寄存器复用
    temps = context.temp_register_allocator
    addr_sew_vl = temps.alloc_gpr()   # addr → sew_enc → vl
    base_addr = temps.alloc_gpr()      # base → addr for vl store
    lmul_enc = temps.alloc_gpr()       # lmul encoding
    vlmax = temps.alloc_gpr()          # VLMAX result
    tmp = temps.alloc_gpr()            # scratch
    old_vtype = temps.alloc_gpr() if keep_vl else None
    old_vlmax = temps.alloc_gpr() if keep_vl else None

    lines.append(f"    # vsetvl {insn.op_str} (256-bit mode, vtype from {rs2})")
    lines.append("")

    invalid_label = new_label("vsetvl_invalid_vtype")
    done_label = new_label("vsetvl_done")

    if keep_vl:
        lines.append(f"    li      {base_addr}, {vtype_offset:#x}")
        lines.append(f"    add     {base_addr}, t6, {base_addr}")
        lines.append(f"    ld      {old_vtype}, 0({base_addr})      # old CSR.vtype for x0,x0 VLMAX check")
        emit_vlmax_from_vtype(lines, vtype_reg=old_vtype, out_reg=old_vlmax, sew_reg=addr_sew_vl, base_reg=base_addr, lmul_reg=lmul_enc, tmp_reg=tmp, source_vlenb=allocator.vlenb, invalid_label=invalid_label, new_label=new_label, prefix="vsetvl_old_vlmax")
        lines.append("")

    # vill 或本 backend 不支持的 vtype 编码按非法 vtype 处理。
    lines.append(f"    bltz    {rs2}, {invalid_label}              # incoming vtype has vill set")
    lines.append(f"    srli    {tmp}, {rs2}, 8")
    lines.append(f"    bnez    {tmp}, {invalid_label}              # vtype reserved bits [62:8] set")

    # SEW 编码提取 (addr_sew_vl 复用为 sew_enc)
    lines.append(f"    srli    {addr_sew_vl}, {rs2}, 3")
    lines.append(f"    andi    {addr_sew_vl}, {addr_sew_vl}, 7    # sew_enc")
    lines.append(f"    li      {tmp}, 3")
    lines.append(f"    bltu    {tmp}, {addr_sew_vl}, {invalid_label}  # e128+ unsupported in this backend")

    # LMUL 编码提取
    lines.append(f"    andi    {lmul_enc}, {rs2}, 7               # lmul_enc")
    lines.append(f"    li      {tmp}, 4")
    lines.append(f"    beq     {lmul_enc}, {tmp}, {invalid_label}     # vlmul=100 is reserved")

    # vtype CSR 写入
    lines.append(f"    li      {base_addr}, {vtype_offset:#x}")
    lines.append(f"    add     {base_addr}, t6, {base_addr}")
    lines.append(f"    sd      {rs2}, 0({base_addr})              # CSR.vtype = {rs2}")

    # VLMAX 的源 VLENB 来自统一布局对象；默认仍是 128 B，但不能在 handler
    # 中复制 ABI 常量，否则非默认 profile 会与 StateTracker 发生漂移。
    lines.append(f"    li      {base_addr}, {allocator.vlenb}")
    lines.append(
        f"    srl     {base_addr}, {base_addr}, {addr_sew_vl}  # base = VLENB >> sew_enc"
    )

    # 分支: 整数 LMUL(0-3) vs 分数 LMUL(5-7)
    frac_label = new_label("vsetvl_frac")
    vlmax_done = new_label("vsetvl_vlmax_done")

    lines.append(f"    andi    {tmp}, {lmul_enc}, 4              # bit 2 = fractional?")
    lines.append(f"    bnez    {tmp}, {frac_label}")
    lines.append(f"    sll     {vlmax}, {base_addr}, {lmul_enc}  # VLMAX = base << lmul")
    lines.append(f"    j       {vlmax_done}")
    lines.append(f"{frac_label}:")
    lines.append(f"    li      {tmp}, 8")
    lines.append(f"    sub     {tmp}, {tmp}, {lmul_enc}")
    lines.append(f"    srl     {vlmax}, {base_addr}, {tmp}       # VLMAX = base >> (8-lmul_enc)")
    lines.append(f"{vlmax_done}:")
    if keep_vl:
        lines.append(f"    bne     {old_vlmax}, {vlmax}, {invalid_label}  # x0,x0 requires unchanged VLMAX")

    # 计算 VL (addr_sew_vl 复用为 vl_reg)
    if keep_vl:
        lines.append(f"    li      {base_addr}, {vl_offset:#x}")
        lines.append(f"    add     {base_addr}, t6, {base_addr}")
        lines.append(f"    ld      {addr_sew_vl}, 0({base_addr})      # rs1=x0, rd=x0: vl unchanged")
    elif rs1_is_zero:
        lines.append(f"    mv      {addr_sew_vl}, {vlmax}            # VL = VLMAX (rs1 == x0)")
    else:
        vl_skip = new_label("vsetvl_vl_skip")
        lines.append(f"    mv      {addr_sew_vl}, {vlmax}")
        lines.append(f"    bltu    {vlmax}, {rs1}, {vl_skip}")
        lines.append(f"    mv      {addr_sew_vl}, {rs1}")
        lines.append(f"{vl_skip}:")

    # 写入 VL CSR (base_addr 复用为 addr_reg)
    if not keep_vl:
        lines.append(f"    li      {base_addr}, {vl_offset:#x}")
        lines.append(f"    add     {base_addr}, t6, {base_addr}")
        lines.append(f"    sd      {addr_sew_vl}, 0({base_addr})              # CSR.vl = VL")

    emit_clear_vstart(lines, base_addr)
    if not rd_is_zero:
        lines.append(f"    mv      {rd}, {addr_sew_vl}")

    lines.append(f"    j       {done_label}")
    lines.append(f"{invalid_label}:")
    lines.append(f"    li      {tmp}, 1")
    lines.append(f"    slli    {tmp}, {tmp}, 63                 # vill bit for RV64")
    lines.append(f"    li      {base_addr}, {vtype_offset:#x}")
    lines.append(f"    add     {base_addr}, t6, {base_addr}")
    lines.append(f"    sd      {tmp}, 0({base_addr})              # CSR.vtype = vill")
    lines.append(f"    li      {addr_sew_vl}, 0")
    lines.append(f"    li      {base_addr}, {vl_offset:#x}")
    lines.append(f"    add     {base_addr}, t6, {base_addr}")
    lines.append(f"    sd      {addr_sew_vl}, 0({base_addr})              # CSR.vl = 0")
    emit_clear_vstart(lines, base_addr)
    if not rd_is_zero:
        lines.append(f"    mv      {rd}, {addr_sew_vl}")
    lines.append(f"{done_label}:")

    return lines
