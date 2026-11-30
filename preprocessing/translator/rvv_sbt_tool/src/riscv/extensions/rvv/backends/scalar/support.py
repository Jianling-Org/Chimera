"""标量逐元素执行的地址和掩码支撑。"""

from __future__ import annotations

from collections.abc import Callable
from typing import List
from riscv.frontend.model import RVInstruction
from riscv.extensions.rvv.instruction import uses_explicit_v0_mask
from riscv.extensions.rvv.analysis.model import LEGAL_LMULS
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.extensions.rvv.runtime.layout import CSR_OFFSETS
from riscv.frontend.literals import parse_integer_literal
from riscv.registers import normalize_gpr_name


_LOAD = {1: "lb", 2: "lh", 4: "lw", 8: "ld"}
_LOAD_UNSIGNED = {1: "lbu", 2: "lhu", 4: "lwu", 8: "ld"}
_STORE = {1: "sb", 2: "sh", 4: "sw", 8: "sd"}


def _load_state(register: str, csr: str) -> list[str]:
    return [
        *StateAccessEmitter.emit_address(register, "t6", CSR_OFFSETS[csr]).splitlines(),
        f"    ld      {register}, 0({register})",
    ]


def _scalar_operand(context, register: str, size: int, *, signed: bool) -> tuple[str, list[str]]:
    scalar = normalize_gpr_name(register)
    if scalar is None:
        raise ValueError(f"Expected an integer register, got {register}")
    if scalar == "zero" or size == 8:
        return scalar, []
    narrowed = context.temp_register_allocator.alloc_gpr()
    shift = 64 - 8 * size
    return narrowed, [
        f"    slli    {narrowed}, {scalar}, {shift}",
        f"    {'srai' if signed else 'srli'}    {narrowed}, {narrowed}, {shift}",
    ]


def _integer_immediate(operand: str, *, unsigned: bool = False) -> int:
    value = parse_integer_literal(operand)
    low, high = (0, 31) if unsigned else (-16, 15)
    if not low <= value <= high:
        raise ValueError(f"Immediate must be in [{low}, {high}]: {operand}")
    return value


def _lane_addresses(context, operands: tuple[tuple[str, int], ...]):
    """One advancing pointer per element width, shared across register groups."""
    offsets = {reg: context.layout.get_offset(reg) for reg, _ in operands}
    base = min(offsets.values())
    if max(offsets.values()) - base > 2047:
        base = 2048
    pointers = {size: context.temp_register_allocator.alloc_gpr()
                for size in dict.fromkeys(size for _, size in operands)}
    setup = [
        line
        for pointer in pointers.values()
        for line in StateAccessEmitter.emit_address(pointer, "t6", base).splitlines()
    ]

    def address(reg: str, size: int, lane: int = 0) -> str:
        return f"{offsets[reg] - base + lane * size}({pointers[size]})"

    return setup, tuple((pointer, size) for size, pointer in pointers.items()), address


def _vector_group_bounds(context, register: str, eew: int) -> tuple[int, int]:
    """Return one non-segment operand group's simulated byte range."""
    state = context.state
    number = _parse_vector_register_number(register)
    emul = 1 if eew == 1 else state.lmul * eew / state.sew
    if emul not in LEGAL_LMULS:
        raise ValueError(f"{register}: unsupported EMUL={emul:g}")
    registers = max(1, int(emul))
    if number % registers or number + registers > 32:
        raise ValueError(f"{register}: misaligned or out-of-range EMUL={emul:g} group")
    start = context.layout.get_offset(register)
    return start, start + int(emul * context.layout.vreg_size)


def _validate_vector_groups(context, destination_eew: int, sources) -> None:
    """Enforce overlap for plain groups; segment/slide/gather use source validation."""
    state = context.state
    if state.sew not in (8, 16, 32, 64) or state.lmul not in LEGAL_LMULS:
        raise ValueError(f"Invalid vector configuration: e{state.sew}, LMUL={state.lmul}")
    destination = context.instruction.operands[0]
    dst_start, dst_end = _vector_group_bounds(context, destination, destination_eew)
    if destination_eew != 1 and dst_start == 0 and uses_explicit_v0_mask(context.instruction):
        raise ValueError("Masked data destination must not overlap v0")
    for register, eew in sources:
        src_start, src_end = _vector_group_bounds(context, register, eew)
        if max(dst_start, src_start) >= min(dst_end, src_end) or eew == destination_eew:
            continue
        if destination_eew < eew and dst_start == src_start:
            continue
        if (
            destination_eew > eew
            and src_end == dst_end
            and src_end - src_start >= context.layout.vreg_size
        ):
            continue
        raise ValueError(f"Illegal overlapping vector groups: {destination}, {register}")


def _advance_pointers(steps: tuple[tuple[str, int | str], ...], count: str, scratch: str) -> list[str]:
    lines = []
    for reg, step in steps:
        distance = count
        if step != 1:
            distance = scratch
            if isinstance(step, str):
                lines.append(f"    mul     {distance}, {count}, {step}")
            elif step & (step - 1):
                lines.extend([f"    li      {distance}, {step}", f"    mul     {distance}, {count}, {distance}"])
            else:
                lines.append(f"    slli    {distance}, {count}, {step.bit_length() - 1}")
        lines.append(f"    add     {reg}, {reg}, {distance}")
    return lines


def _resume_unmasked(context, remaining: str, steps, scratch: str | None, done: str,
                     *, first: int = 0, resume_at: str | None = None) -> list[str]:
    start = scratch or context.temp_register_allocator.alloc_gpr()
    loop = context.new_label("resume_lanes")
    lines = [*_load_state(start, "vstart"), f"    beqz    {start}, {loop}"]
    if first:
        lines.append(f"    addi    {remaining}, {remaining}, {first}")
    lines.append(f"    bgeu    {start}, {remaining}, {done}")
    if first:
        lines.extend([f"    addi    {remaining}, {remaining}, {-first}",
                      f"    addi    {start}, {start}, {-first}", f"    blez    {start}, {loop}"])
    lines.extend([*_advance_pointers(steps, start, remaining), *_load_state(remaining, "vl")])
    if first:
        lines.append(f"    addi    {remaining}, {remaining}, {-first}")
    lines.append(f"    sub     {remaining}, {remaining}, {start}")
    if resume_at:
        lines.append(f"    j       {resume_at}")
    lines.append(f"{loop}:")
    return lines


def _emit_forward_loop(
    context,
    remaining: str,
    active: list[str],
    steps: tuple[tuple[str, int | str], ...],
    *,
    mask_offset: int | None = None,
    mask_start: int = 0,
    scratch: str | None = None,
    inactive: list[str] | None = None,
    resume_to: str | None = None,
) -> list[str]:
    """Emit a forward loop entered with nonzero VL and initialized pointers.

    Steps are byte widths or byte strides. Pointers in steps advance even
    for inactive elements. The initial mask bit can be within the first
    64-bit word.
    """
    prefix = context.instruction.opcode.replace(".", "_")
    loop = context.new_label(prefix)
    advance = [
        f"    {'addi' if isinstance(step, int) else 'add':<7} {reg}, {reg}, {step}"
        for reg, step in steps
    ]
    if mask_offset is None:
        return [
            *(_resume_unmasked(context, remaining, steps, scratch, resume_to, first=mask_start) if resume_to else ()),
            f"{loop}:", *active, *advance,
            f"    addi    {remaining}, {remaining}, -1",
            f"    bnez    {remaining}, {loop}",
        ]

    temps = context.temp_register_allocator
    mask_address, mask_bits, lanes = (temps.alloc_gpr() for _ in range(3))
    if scratch is None:
        scratch = temps.alloc_gpr()
    chunk, limit, loaded, next_chunk = (
        f"{loop}_{suffix}" for suffix in ("chunk", "limit", "loaded", "next")
    )
    skip = context.new_label(f"{prefix}_mask_skip")
    lines = StateAccessEmitter.emit_address(mask_address, "t6", mask_offset).splitlines()
    if resume_to:
        first = f"{loop}_first" if mask_start else chunk
        lines.extend([*_load_state(lanes, "vstart"), f"    beqz    {lanes}, {first}"])
        if mask_start:
            lines.extend([f"    li      {scratch}, {mask_start}", f"    bleu    {lanes}, {scratch}, {first}",
                          f"    addi    {lanes}, {lanes}, {-mask_start}"])
        lines.extend([
            f"    bgeu    {lanes}, {remaining}, {resume_to}", f"    sub     {remaining}, {remaining}, {lanes}",
            *_advance_pointers(steps, lanes, scratch),
        ])
        if mask_start:
            lines.append(f"    addi    {lanes}, {lanes}, {mask_start}")
        lines.extend([
            f"    srli    {scratch}, {lanes}, 6", f"    slli    {scratch}, {scratch}, 3",
            f"    add     {mask_address}, {mask_address}, {scratch}",
            f"    ld      {mask_bits}, 0({mask_address})", f"    andi    {lanes}, {lanes}, 63",
            f"    srl     {mask_bits}, {mask_bits}, {lanes}", f"    li      {scratch}, 64",
            f"    sub     {lanes}, {scratch}, {lanes}", f"    j       {limit}",
        ])
        if mask_start:
            lines.append(f"{first}:")
    if mask_start:
        lines.extend([
            f"    ld      {mask_bits}, 0({mask_address})",
            f"    srli    {mask_bits}, {mask_bits}, {mask_start}",
            f"    li      {lanes}, {64 - mask_start}",
            f"    j       {limit}",
        ])
    lines.extend([
        f"{chunk}:",
        f"    ld      {mask_bits}, 0({mask_address})",
        f"    li      {lanes}, 64",
        f"{limit}:",
        f"    bgeu    {remaining}, {lanes}, {loaded}",
        f"    mv      {lanes}, {remaining}",
        f"{loaded}:",
        f"    addi    {mask_address}, {mask_address}, 8",
        f"    sub     {remaining}, {remaining}, {lanes}",
    ])
    if inactive is None:
        # An empty mask word advances the streams without doing any lane work.
        lines.append(f"    bnez    {mask_bits}, {loop}")
        lines.extend(_advance_pointers(steps, lanes, scratch))
        lines.append(f"    j       {next_chunk}")
    lines.extend([
        f"{loop}:",
        f"    andi    {scratch}, {mask_bits}, 1",
        f"    srli    {mask_bits}, {mask_bits}, 1",
        f"    beqz    {scratch}, {skip}",
        *active,
    ])
    if inactive is None:
        lines.append(f"{skip}:")
    else:
        finish_lane = f"{loop}_advance"
        lines.extend([f"    j       {finish_lane}", f"{skip}:", *inactive, f"{finish_lane}:"])
    lines.extend([
        *advance,
        f"    addi    {lanes}, {lanes}, -1",
        f"    bnez    {lanes}, {loop}",
        f"{next_chunk}:",
        f"    bnez    {remaining}, {chunk}",
    ])
    return lines


def _emit_copy_loop(
    context,
    remaining: str,
    src: str,
    dst: str,
    value: str,
    size: int,
    *,
    pack_words: bool = False,
    mask_offset: int | None = None,
    mask_start: int = 0,
    resume_to: str | None = None,
) -> list[str]:
    """Copy nonzero element counts. Word packing requires aligned, unmasked streams."""
    load, store = _LOAD_UNSIGNED[size], _STORE[size]
    steps = ((src, size), (dst, size))
    active = [f"    {load:<7} {value}, 0({src})", f"    {store:<7} {value}, 0({dst})"]
    lines = []
    if pack_words:
        lanes = 8 // size
        loop = context.new_label("copy_word")
        tail, done = f"{loop}_tail", f"{loop}_done"
        if resume_to:
            restart = f"{loop}_resume"
            lines.extend([*_load_state(value, "vstart"), f"    bnez    {value}, {restart}"])
        lines.extend([
            f"    addi    {remaining}, {remaining}, {-lanes}",
            f"    bltz    {remaining}, {tail}",
            f"{loop}:",
            f"    ld      {value}, 0({src})",
            f"    sd      {value}, 0({dst})",
            f"    addi    {src}, {src}, 8",
            f"    addi    {dst}, {dst}, 8",
            f"    addi    {remaining}, {remaining}, {-lanes}",
            f"    bgez    {remaining}, {loop}",
            f"{tail}:",
            f"    andi    {remaining}, {remaining}, {lanes - 1}",
            f"    beqz    {remaining}, {done}",
        ])
    lines.extend(_emit_forward_loop(
        context, remaining, active, steps, mask_offset=mask_offset, mask_start=mask_start, scratch=value,
        resume_to=resume_to if not pack_words else None,
    ))
    if pack_words:
        if resume_to:
            lines.extend([f"    j       {done}", f"{restart}:",
                          *_emit_forward_loop(context, remaining, active, steps, scratch=value, resume_to=resume_to)])
        lines.append(f"{done}:")
    return lines


def _emit_lane_loop(
    context,
    remaining: str,
    steps: tuple[tuple[str, int], ...],
    emit_lane: Callable[[int], list[str]],
    *,
    scratch: str | None = None,
    resume_to: str | None = None,
) -> list[str]:
    """Unroll the unmasked lanes and load each execution-mask word once."""
    unroll = 4
    masked = uses_explicit_v0_mask(context.instruction)
    if masked or context.state.get_vlmax() < unroll:
        return _emit_forward_loop(
            context, remaining, emit_lane(0), steps,
            mask_offset=context.layout.get_offset("v0") if masked else None, scratch=scratch,
            resume_to=resume_to,
        )

    loop = context.new_label(context.instruction.opcode.replace(".", "_"))
    single, tail, tail_loop, end = (f"{loop}_{suffix}" for suffix in ("single", "tail", "tail_loop", "end"))
    lines = [
        *(_resume_unmasked(context, remaining, steps, scratch, resume_to) if resume_to else ()),
        f"    addi    {remaining}, {remaining}, -1",
        f"    beqz    {remaining}, {single}",
        f"    addi    {remaining}, {remaining}, {1 - unroll}",
        f"    bltz    {remaining}, {tail}",
        f"{loop}:",
    ]
    for lane in range(unroll):
        lines.extend(emit_lane(lane))
    lines.extend(f"    addi    {ptr}, {ptr}, {unroll * step}" for ptr, step in steps)
    lines.extend([
        f"    addi    {remaining}, {remaining}, {-unroll}",
        f"    bgez    {remaining}, {loop}",
        f"{tail}:",
        f"    andi    {remaining}, {remaining}, {unroll - 1}",
        f"    beqz    {remaining}, {end}",
        f"{tail_loop}:", *emit_lane(0),
        *(f"    addi    {ptr}, {ptr}, {step}" for ptr, step in steps),
        f"    addi    {remaining}, {remaining}, -1",
        f"    bnez    {remaining}, {tail_loop}",
        f"    j       {end}",
        f"{single}:", *emit_lane(0),
        f"{end}:",
    ])
    return lines


def emit_mask_skip_guard(
    lines: List[str],
    element_index_reg: str,
    mask_chunk_reg: str,
    shift_reg: str,
    skip_label: str,
) -> None:
    """
    生成统一的“若 v0[i] == 0 则跳过当前元素”模板。

    Mask 位布局 (标量模式):
    - 以 64-bit 为单位 (ld) 读取 simulated_cpu_state 中 v0 的 mask 字节
    - 元素 i 的 mask bit 位于 offset(i/64) 的第 (i%64) bit
    - 这在 little-endian RISC-V 上与 RVV 1.0 bit-packed 布局 (bit i
      位于 byte i/8 的 i%8 位) 兼容: ld 将 byte 0 读入 bit 0-7
    - 与 256-bit 模式 (backends/rvv256/support.py 的 _emit_mask_extraction_chunk) 的逐字节 lbu 访问在位级
      结果上一致, 均遵循 RVV 1.0 spec

    参考了 QEMU `vext_elem_mask()` 的位读取思路。

    参数约束：
    - `element_index_reg` 中保存“元素索引 i”，而不是字节偏移；
    - `mask_chunk_reg` / `shift_reg` 会被本模板覆盖；
    - `t6` 依旧被视为 `simulated_cpu_state` 基址。
    """

    lines.append("    # masked form: 读取 v0[i]，若当前 mask bit 为 0 则跳过本元素")
    lines.append(
        f"    srli    {mask_chunk_reg}, {element_index_reg}, 6    # chunk = i / 64"
    )
    lines.append(
        f"    slli    {mask_chunk_reg}, {mask_chunk_reg}, 3    # byte offset = chunk * 8"
    )
    lines.append(
        f"    add     {mask_chunk_reg}, t6, {mask_chunk_reg}    # v0 chunk address"
    )
    lines.append(
        f"    ld      {mask_chunk_reg}, 0({mask_chunk_reg})    # load 64-bit mask chunk"
    )
    lines.append(
        f"    andi    {shift_reg}, {element_index_reg}, 63    # shift = i % 64"
    )
    lines.append(
        f"    srl     {mask_chunk_reg}, {mask_chunk_reg}, {shift_reg}"
    )
    lines.append(f"    andi    {mask_chunk_reg}, {mask_chunk_reg}, 1")
    lines.append(f"    beqz    {mask_chunk_reg}, {skip_label}")


def _emit_element_shift(
    lines: List[str],
    element_size: int,
    shift_reg: str = "t2"
) -> None:
    """
    根据元素大小对指定寄存器生成移位指令。

    :param lines: 输出行列表
    :param element_size: 元素大小 (字节)
    :param shift_reg: 需要原地左移的寄存器
    """
    if element_size == 8:
        lines.append(f"    slli    {shift_reg}, {shift_reg}, 3           # {shift_reg} = i * 8 (64-bit)")
    elif element_size == 4:
        lines.append(f"    slli    {shift_reg}, {shift_reg}, 2           # {shift_reg} = i * 4 (32-bit)")
    elif element_size == 2:
        lines.append(f"    slli    {shift_reg}, {shift_reg}, 1           # {shift_reg} = i * 2 (16-bit)")
    elif element_size == 1:
        # 8-bit 元素不需要移位，寄存器本身已经是字节偏移。
        pass
    else:
        raise ValueError(f"不支持的元素大小: {element_size} bytes")


def _parse_vector_register_number(reg_name: str) -> int:
    """
    解析形如 `v8` 的向量寄存器名，并返回寄存器编号。

    这个辅助函数主要服务于 `vmv4r.v` 这类“整组寄存器搬运"指令，
    因为这类指令需要按物理向量寄存器编号推导复制范围。
    """
    reg_name = reg_name.strip().lower()
    if not reg_name.startswith('v') or not reg_name[1:].isdigit():
        raise ValueError(f"无效向量寄存器名: {reg_name}")

    reg_num = int(reg_name[1:])
    if not 0 <= reg_num <= 31:
        raise ValueError(f"向量寄存器编号超出范围: {reg_name}")
    return reg_num


def _maybe_emit_mask_skip_guard(
    lines: List[str],
    insn: RVInstruction,
    new_label,
    element_index_reg: str,
    mask_chunk_reg: str,
    shift_reg: str,
    label_prefix: str,
) -> str | None:
    """
    若当前指令带 `v0.t`，则生成统一的 masked-off 跳过逻辑。

    第一阶段的策略非常保守：
    - active 元素：照常执行当前 handler 的标量语义；
    - masked-off 元素：直接跳到本轮循环的收尾，既不计算也不写回。

    这样天然满足“保留旧值"的目标，因为目标位置根本没有被覆盖。
    """
    if not uses_explicit_v0_mask(insn):
        return None

    skip_label = new_label(label_prefix)
    emit_mask_skip_guard(
        lines=lines,
        element_index_reg=element_index_reg,
        mask_chunk_reg=mask_chunk_reg,
        shift_reg=shift_reg,
        skip_label=skip_label,
    )
    return skip_label
