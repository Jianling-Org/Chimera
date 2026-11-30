# SPDX-License-Identifier: Apache-2.0
"""Binary16 arithmetic using the RV64GC scalar instruction set."""

from riscv.extensions.rvv.backends.scalar.support import (
    _emit_forward_loop, _emit_lane_loop, _lane_addresses, _load_state,
)
from riscv.extensions.rvv.instruction import uses_explicit_v0_mask
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.registers import normalize_fpr_name


def _emit_fp16_to_fp32(
    lines: list[str], new_label, value: str, sign: str, exponent: str, fraction: str,
) -> None:
    _emit_widen_fp16(lines, new_label, value, sign, exponent, fraction, canonical_nan=True)


def _emit_widen_fp16(
    lines: list[str], new_label, value: str, sign: str, exponent: str, fraction: str,
    *, width: int = 32, canonical_nan: bool = False,
) -> None:
    """Widen bits without consuming a signaling NaN unless this is an FP conversion."""
    label = new_label("fp16_widen")
    fraction_bits, bias = (23, 127) if width == 32 else (52, 1023)
    growth = fraction_bits - 10
    infinity = (2 * bias + 1) << fraction_bits
    lines.extend([
        f"    srli    {sign}, {value}, 15",
        f"    slli    {sign}, {sign}, {width - 1}",
        f"    srli    {exponent}, {value}, 10",
        f"    andi    {exponent}, {exponent}, 31",
        f"    addi    {fraction}, {exponent}, -1",
        f"    sltiu   {fraction}, {fraction}, 30",
        f"    beqz    {fraction}, {label}_edge",
        # The exponent and fraction move together for normal operands.
        f"    slli    {value}, {value}, 49",
        f"    srli    {value}, {value}, {49 - growth}",
        f"    li      {exponent}, {(bias - 15) << fraction_bits:#x}",
        f"    add     {value}, {value}, {exponent}",
        f"    j       {label}_sign",
        f"{label}_edge:",
        f"    andi    {fraction}, {value}, 1023",
        f"    bnez    {exponent}, {label}_special",
        f"    li      {value}, 0",
        f"    beqz    {fraction}, {label}_sign",
        f"    li      {exponent}, {bias - 14}",
        f"{label}_normalize:",
        f"    andi    {value}, {fraction}, 1024",
        f"    bnez    {value}, {label}_normalized",
        f"    slli    {fraction}, {fraction}, 1",
        f"    addi    {exponent}, {exponent}, -1",
        f"    j       {label}_normalize",
        f"{label}_normalized:",
        f"    andi    {fraction}, {fraction}, 1023",
        f"    slli    {fraction}, {fraction}, {growth}",
        f"    slli    {exponent}, {exponent}, {fraction_bits}",
        f"    or      {value}, {fraction}, {exponent}",
        f"    j       {label}_sign",
        f"{label}_special:",
        f"    li      {value}, {infinity:#x}",
    ])
    if canonical_nan:
        lines.extend([
            f"    beqz    {fraction}, {label}_sign",
            f"    andi    {exponent}, {fraction}, 512",
            f"    bnez    {exponent}, {label}_nan",
            "    csrsi   fflags, 16",
            f"{label}_nan:",
            f"    li      {value}, {infinity | (1 << (fraction_bits - 1)):#x}",
            f"    j       {label}_end",
        ])
    else:
        lines.extend([f"    slli    {fraction}, {fraction}, {growth}", f"    or      {value}, {value}, {fraction}"])
    lines.extend([
        f"{label}_sign:",
        f"    or      {value}, {value}, {sign}",
        f"{label}_end:",
    ])


def _read_fp16_scalar(context, value: str, scratch: str, operand: str) -> list[str]:
    scalar = normalize_fpr_name(operand)
    if scalar is None:
        raise ValueError(f"Expected a floating-point register, got {operand}")
    label = context.new_label("fp16_nanbox")
    return [
        f"    fmv.x.d {value}, {scalar}",
        f"    srai    {scratch}, {value}, 16",
        f"    addi    {scratch}, {scratch}, 1",
        f"    bnez    {scratch}, {label}_invalid",
        f"    slli    {value}, {value}, 48",
        f"    srli    {value}, {value}, 48",
        f"    j       {label}_done",
        f"{label}_invalid:", f"    li      {value}, 0x7e00",
        f"{label}_done:",
    ]


def _emit_normal_product(
    value: str, sign: str, exponent: str, significand: str, work: str,
    lhs: str, rhs: str, edge: str, ready: str,
) -> list[str]:
    """Multiply two normal binary16 significands exactly, with no FP conversions."""
    return [
        f"    lhu     {value}, {lhs}",
        f"    lhu     {significand}, {rhs}",
        f"    srli    {exponent}, {value}, 10",
        f"    andi    {exponent}, {exponent}, 31",
        f"    srli    {work}, {significand}, 10",
        f"    andi    {work}, {work}, 31",
        f"    addi    {sign}, {exponent}, -1",
        f"    sltiu   {sign}, {sign}, 30",
        f"    beqz    {sign}, {edge}",
        f"    addi    {sign}, {work}, -1",
        f"    sltiu   {sign}, {sign}, 30",
        f"    beqz    {sign}, {edge}",
        f"    add     {exponent}, {exponent}, {work}",
        f"    addi    {exponent}, {exponent}, -16",
        f"    xor     {sign}, {value}, {significand}",
        f"    srli    {sign}, {sign}, 15",
        f"    andi    {value}, {value}, 1023",
        f"    andi    {significand}, {significand}, 1023",
        f"    ori     {value}, {value}, 1024",
        f"    ori     {significand}, {significand}, 1024",
        f"    mul     {value}, {value}, {significand}",
        # Products have their leading bit at 20 or 21. Keep four rounding bits.
        f"    srli    {work}, {value}, 21",
        f"    add     {exponent}, {exponent}, {work}",
        f"    addi    {work}, {work}, 6",
        f"    srl     {significand}, {value}, {work}",
        f"    neg     {work}, {work}",
        f"    sll     {value}, {value}, {work}",
        f"    snez    {value}, {value}",
        f"    or      {significand}, {significand}, {value}",
        f"    j       {ready}",
    ]


def _prepare_for_narrowing(
    context, value: str, sign: str, exponent: str, significand: str, work: str, flags: str,
    ready: str, signed: str, end: str, width: int,
) -> list[str]:
    """Unpack sign-extended binary32 or binary64 bits for binary16 rounding."""
    label = context.new_label("fp16_narrow")
    fraction_bits, bias = (23, 127) if width == 32 else (52, 1023)
    extract, special, infinity, nan = (
        f"{label}_{suffix}" for suffix in ("extract", "special", "inf", "nan")
    )
    return [
        f"    slt     {sign}, {value}, zero",
        f"    srli    {exponent}, {value}, {fraction_bits}",
        f"    andi    {exponent}, {exponent}, {2 * bias + 1}",
        f"    slli    {value}, {value}, {64 - fraction_bits}",
        f"    bnez    {exponent}, {extract}",
        f"    beqz    {value}, {signed}",
        # These subnormals are below half a binary16 ULP at zero.
        f"    li      {exponent}, -15",
        f"    li      {significand}, 1",
        f"    j       {ready}",
        f"{extract}:",
        f"    li      {work}, {2 * bias + 1}",
        f"    beq     {exponent}, {work}, {special}",
        f"    addi    {exponent}, {exponent}, {14 - bias}",
        # Retain the hidden bit and four rounding bits. Jam the rest into bit 0.
        f"    srli    {significand}, {value}, 50",
        f"    slli    {value}, {value}, 14",
        f"    snez    {value}, {value}",
        f"    li      {work}, 0x4000",
        f"    or      {significand}, {significand}, {work}",
        f"    or      {significand}, {significand}, {value}",
        f"    j       {ready}",
        f"{special}:",
        f"    beqz    {value}, {infinity}",
        f"    bltz    {value}, {nan}",
        f"    ori     {flags}, {flags}, 16",
        f"{nan}:",
        f"    li      {value}, 0x7e00",
        f"    j       {end}",
        f"{infinity}:",
        f"    li      {value}, 0x7c00",
        f"    j       {signed}",
    ]


def _round_fp16(
    context, value: str, sign: str, exponent: str, significand: str,
    work: str, mode: str, increments: str, flags: str,
    ready: str, signed: str, end: str,
) -> list[str]:
    """Round to binary16 with guard, round and sticky bits."""
    label = context.new_label("fp16_round")
    tiny, rounded, exact, pack, overflow = (
        f"{label}_{suffix}" for suffix in ("tiny", "rounded", "exact", "pack", "overflow")
    )
    load_increment = [
        f"    slli    {value}, {sign}, 2",
        f"    srl     {value}, {increments}, {value}",
        f"    andi    {value}, {value}, 15",
    ]
    return [
        f"{ready}:",
        f"    li      {work}, 30",
        f"    bge     {exponent}, {work}, {overflow}",
        f"    bltz    {exponent}, {tiny}",
        f"{rounded}:",
        f"    andi    {work}, {significand}, 15",
        f"    beqz    {work}, {exact}",
        f"    ori     {flags}, {flags}, 1",
        *load_increment,
        f"    add     {significand}, {significand}, {value}",
        f"    srli    {significand}, {significand}, 4",
        f"    bnez    {mode}, {pack}",
        f"    addi    {work}, {work}, -8",
        f"    bnez    {work}, {pack}",
        f"    andi    {significand}, {significand}, -2",
        f"    j       {pack}",
        f"{exact}:",
        f"    srli    {significand}, {significand}, 4",
        f"{pack}:",
        f"    slli    {exponent}, {exponent}, 10",
        f"    add     {value}, {exponent}, {significand}",
        f"    li      {work}, 0x7c00",
        f"    bgeu    {value}, {work}, {overflow}",
        f"    j       {signed}",
        f"{tiny}:",
        # Clamp the shift before RV64 reduces a register shift count modulo 64.
        f"    li      {work}, -15",
        f"    bge     {exponent}, {work}, {tiny}_shift",
        f"    mv      {exponent}, {work}",
        f"{tiny}_shift:",
        # Test tininess at binary16 precision with an unbounded exponent,
        # before shifting into the actual subnormal encoding.
        *load_increment,
        f"    add     {value}, {significand}, {value}",
        f"    li      {work}, 0x8000",
        f"    sltu    {value}, {value}, {work}",
        f"    slti    {work}, {exponent}, -1",
        f"    or      {value}, {value}, {work}",
        f"    sll     {work}, {significand}, {exponent}",
        f"    snez    {work}, {work}",
        f"    neg     {exponent}, {exponent}",
        f"    srl     {significand}, {significand}, {exponent}",
        f"    or      {significand}, {significand}, {work}",
        f"    li      {exponent}, 0",
        f"    andi    {work}, {significand}, 15",
        f"    beqz    {work}, {rounded}",
        f"    slli    {value}, {value}, 1",
        f"    or      {flags}, {flags}, {value}",
        f"    j       {rounded}",
        f"{overflow}:",
        f"    ori     {flags}, {flags}, 5",
        *load_increment,
        f"    seqz    {work}, {value}",
        f"    li      {value}, 0x7c00",
        f"    sub     {value}, {value}, {work}",
        f"{signed}:",
        f"    slli    {sign}, {sign}, 15",
        f"    or      {value}, {value}, {sign}",
        f"{end}:",
    ]


class _RoundToFP16:
    def __init__(self, context):
        self.context = context
        alloc = context.temp_register_allocator.alloc_gpr
        self.value, self.sign, self.exponent, self.significand, self.work, self.mode, self.increments, self.flags = (
            alloc() for _ in range(8)
        )

    def setup(self) -> list[str]:
        # Positive and negative increments for RNE, RTZ, RDN, RUP, RMM.
        return [
            f"    frrm    {self.mode}",
            f"    slli    {self.work}, {self.mode}, 3",
            f"    li      {self.increments}, 0x880ff00088",
            f"    srl     {self.increments}, {self.increments}, {self.work}",
            f"    li      {self.flags}, 0",
        ]

    def emit(self, width: int, ready: str | None = None) -> list[str]:
        label = self.context.new_label("fp16_pack")
        ready = ready or f"{label}_ready"
        signed, end = f"{label}_sign", f"{label}_end"
        registers = self.value, self.sign, self.exponent, self.significand, self.work
        return [
            *_prepare_for_narrowing(self.context, *registers, self.flags, ready, signed, end, width),
            *_round_fp16(self.context, *registers, self.mode, self.increments, self.flags, ready, signed, end),
        ]

    def widen(self, fp: str, width: int = 32) -> list[str]:
        lines: list[str] = []
        _emit_widen_fp16(lines, self.context.new_label, self.value, self.sign, self.exponent,
                        self.significand, width=width)
        lines.append(f"    fmv.{'w' if width == 32 else 'd'}.x {fp}, {self.value}")
        return lines

    def commit(self, done: str) -> list[str]:
        return [f"    beqz    {self.flags}, {done}", f"    csrs    fflags, {self.flags}"]


def _build_fp16_bits_lines(context, *, operation: str) -> list[str]:
    vd, vs2 = context.instruction.operands[:2]
    temps = context.temp_register_allocator
    remaining, value, bits = (temps.alloc_gpr() for _ in range(3))
    setup, steps, address = _lane_addresses(context, ((vd, 2), (vs2, 2)))
    negate = operation == "sgnjn"
    done = context.new_label("fp16_sign_done")

    def emit_lane(lane: int) -> list[str]:
        return [
            f"    lhu     {value}, {address(vs2, 2, lane)}",
            f"    {'xor' if negate else 'and'}     {value}, {value}, {bits}",
            f"    sh      {value}, {address(vd, 2, lane)}",
        ]

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        f"    li      {bits}, {'0x8000' if negate else '0x7fff'}",
        *_emit_lane_loop(context, remaining, steps, emit_lane, scratch=value, resume_to=done), f"{done}:",
    ]


def _build_fp16_lines(context, *, operation: str | None = None, indices: tuple[int, ...] = (),
                      scalar_index: int | None = None) -> list[str]:
    if operation in {"sgnjn", "sgnjx"}:
        return _build_fp16_bits_lines(context, operation=operation)
    insn = context.instruction
    vd, vs2 = insn.operands[:2]
    temps = context.temp_register_allocator
    remaining = temps.alloc_gpr()
    rounding = _RoundToFP16(context)
    value = rounding.value
    done = context.new_label("fp16_done")
    ready = f"{done}_ready"
    width = 64 if operation in {"madd", "msub", "nmsub"} else 32
    scalar_setup: list[str] = []
    active: list[str] = []
    if operation is None:
        source_size, load, conversion = {
            "vfncvt.f.f.w": (4, "lw", None),
            "vfcvt.f.x.v": (2, "lh", "fcvt.s.w"),
            "vfncvt.f.xu.w": (4, "lwu", "fcvt.s.wu"),
        }[insn.opcode]
        setup, steps, address = _lane_addresses(context, ((vd, 2), (vs2, source_size)))
        active.append(f"    {load:<7} {value}, {address(vs2, source_size)}")
        if conversion:
            fp = temps.alloc_fpr()
            active.extend([f"    {conversion} {fp}, {value}, rne", f"    fmv.x.w {value}, {fp}"])
    else:
        sources = tuple(dict.fromkeys(insn.operands[i] for i in indices if i != scalar_index))
        setup, steps, address = _lane_addresses(context, tuple((reg, 2) for reg in (vd, *sources)))
        if insn.opcode == "vfmul.vv":
            edge = f"{done}_edge"
            active.extend(_emit_normal_product(
                value, rounding.sign, rounding.exponent, rounding.significand, rounding.work,
                address(vs2, 2), address(insn.operands[2], 2), edge, ready,
            ))
            active.append(f"{edge}:")
        values = {reg: temps.alloc_fpr() for reg in sources}
        if scalar_index is not None:
            scalar = temps.alloc_fpr()
            scalar_setup.extend(_read_fp16_scalar(context, value, rounding.work, insn.operands[scalar_index]))
            scalar_setup.extend(rounding.widen(scalar, width))
        for reg, fp in values.items():
            active.extend([f"    lhu     {value}, {address(reg, 2)}", *rounding.widen(fp, width)])
        inputs = ", ".join(scalar if i == scalar_index else values[insn.operands[i]] for i in indices)
        fp = values.get(vd, values[sources[0]])
        # FP32 resolves a binary16 quotient's half-way boundaries with room to
        # spare (the normalized divisor significand is at most 2047). Fused
        # products need FP64 to retain the addend near a binary16 midpoint.
        suffix = "d" if width == 64 else "s"
        active.extend([f"    f{operation}.{suffix} {fp}, {inputs}",
                       f"    fmv.x.{'d' if width == 64 else 'w'} {value}, {fp}"])
    active.extend([*rounding.emit(width, ready), f"    sh      {value}, {address(vd, 2)}"])
    masked = uses_explicit_v0_mask(insn)
    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup, *scalar_setup,
        *rounding.setup(),
        *_emit_forward_loop(context, remaining, active, steps,
                            mask_offset=context.layout.get_offset("v0") if masked else None, scratch=value, resume_to=done),
        *rounding.commit(done), f"{done}:",
    ]


def _build_fp16_to_int_lines(context) -> list[str]:
    vd, vs2 = context.instruction.operands[:2]
    temps = context.temp_register_allocator
    remaining, value, sign, exponent, fraction = (temps.alloc_gpr() for _ in range(5))
    fp = temps.alloc_fpr()
    setup, steps, address = _lane_addresses(context, ((vd, 2), (vs2, 2)))
    done = context.new_label("fp16_int_done")

    def emit_lane(lane: int) -> list[str]:
        fits = context.new_label("fp16_int_fits")
        lines = [f"    lhu     {value}, {address(vs2, 2, lane)}"]
        _emit_widen_fp16(lines, context.new_label, value, sign, exponent, fraction)
        lines.extend([
            f"    fmv.w.x {fp}, {value}", f"    fcvt.w.s {value}, {fp}",
            f"    slli    {sign}, {value}, 48", f"    srai    {sign}, {sign}, 48",
            f"    beq     {value}, {sign}, {fits}", "    csrsi   fflags, 16",
            f"    srai    {sign}, {value}, 63", f"    li      {value}, 0x7fff",
            f"    xor     {value}, {value}, {sign}", f"{fits}:",
            f"    sh      {value}, {address(vd, 2, lane)}",
        ])
        return lines

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        *_emit_lane_loop(context, remaining, steps, emit_lane, scratch=value, resume_to=done), f"{done}:",
    ]


def _build_fp16_widening_mac_lines(context) -> list[str]:
    vd, vs1, vs2 = context.instruction.operands[:3]
    temps = context.temp_register_allocator
    remaining, value, sign, exponent, fraction = (temps.alloc_gpr() for _ in range(5))
    acc = temps.alloc_fpr()
    inputs = {reg: temps.alloc_fpr() for reg in dict.fromkeys((vs1, vs2))}
    setup, steps, address = _lane_addresses(context, ((vd, 4), (vs1, 2), (vs2, 2)))
    done = context.new_label("fp16_wide_mac_done")

    def emit_lane(lane: int) -> list[str]:
        dst = address(vd, 4, lane)
        lines = [f"    flw     {acc}, {dst}"]
        for reg, fp in inputs.items():
            lines.append(f"    lhu     {value}, {address(reg, 2, lane)}")
            _emit_widen_fp16(lines, context.new_label, value, sign, exponent, fraction)
            lines.append(f"    fmv.w.x {fp}, {value}")
        lines.extend([f"    fmadd.s {acc}, {inputs[vs1]}, {inputs[vs2]}, {acc}", f"    fsw     {acc}, {dst}"])
        return lines

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        *_emit_lane_loop(context, remaining, steps, emit_lane, scratch=value, resume_to=done), f"{done}:",
    ]


def _build_fp16_reduction_lines(context, *, operation: str) -> list[str]:
    insn = context.instruction
    vd, vs2, vs1 = insn.operands[:3]
    temps = context.temp_register_allocator
    remaining, pointer = temps.alloc_gpr(), temps.alloc_gpr()
    acc, lane = temps.alloc_fpr(), temps.alloc_fpr()
    widening = insn.opcode.startswith("vfw")
    done = context.new_label("fp16_reduce_done")
    def address(register: str) -> list[str]:
        return StateAccessEmitter.emit_address(pointer, "t6", context.layout.get_offset(register)).splitlines()

    masked = uses_explicit_v0_mask(insn)
    mask = context.layout.get_offset("v0") if masked else None
    lines = [*_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *address(vs1)]
    if widening:
        value, sign, exponent, fraction = (temps.alloc_gpr() for _ in range(4))
        lines.append(f"    flw     {acc}, 0({pointer})")
        lane_lines = [f"    lhu     {value}, 0({pointer})"]
        _emit_widen_fp16(lane_lines, context.new_label, value, sign, exponent, fraction)
        lane_lines.extend([f"    fmv.w.x {lane}, {value}", f"    fadd.s  {acc}, {acc}, {lane}"])
        lines.extend([*address(vs2), *_emit_forward_loop(context, remaining, lane_lines, ((pointer, 2),),
                                                        mask_offset=mask, scratch=value),
                      *address(vd), f"    fsw     {acc}, 0({pointer})", f"{done}:"])
        return lines

    rounding = _RoundToFP16(context)
    value = rounding.value
    result = temps.alloc_gpr()
    summing = operation == "add"
    lines.extend([f"    lhu     {value}, 0({pointer})", f"    mv      {result}, {value}",
                  *rounding.widen(acc), *address(vs2)])
    lane_lines = [f"    lhu     {value}, 0({pointer})", *rounding.widen(lane),
                  f"    f{operation}.s {acc}, {acc}, {lane}"]
    if summing:
        lines.extend(rounding.setup())
        lane_lines.extend([f"    fmv.x.w {value}, {acc}", *rounding.emit(32),
                           f"    mv      {result}, {value}", *rounding.widen(acc)])
    elif masked:
        lines.append(f"    li      {rounding.mode}, 0")
        lane_lines.append(f"    li      {rounding.mode}, 1")
    lines.extend(_emit_forward_loop(context, remaining, lane_lines, ((pointer, 2),),
                                    mask_offset=mask, scratch=value))
    store = f"{done}_store"
    if not summing:
        # All-masked reductions preserve the seed payload, including signaling NaNs.
        if masked:
            lines.append(f"    beqz    {rounding.mode}, {store}")
        lines.extend([*rounding.setup(), f"    fmv.x.w {value}, {acc}", *rounding.emit(32),
                      f"    mv      {result}, {value}"])
    lines.extend([*rounding.commit(store), f"{store}:", *address(vd),
                  f"    sh      {result}, 0({pointer})", f"{done}:"])
    return lines
