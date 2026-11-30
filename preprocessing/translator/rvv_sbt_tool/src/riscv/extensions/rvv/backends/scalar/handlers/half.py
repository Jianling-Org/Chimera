# SPDX-License-Identifier: Apache-2.0
"""Binary16 arithmetic using the RV64GC scalar instruction set."""

from riscv.extensions.rvv.backends.scalar.support import _emit_forward_loop, _lane_addresses, _load_state
from riscv.extensions.rvv.instruction import uses_explicit_v0_mask


def _emit_fp16_to_fp32(
    lines: list[str], new_label, value: str, sign: str, exponent: str, fraction: str,
) -> None:
    """Exactly widen a zero-extended binary16 bit pattern."""
    label = new_label("fp16_widen")
    lines.extend([
        f"    srli    {sign}, {value}, 15",
        f"    slli    {sign}, {sign}, 31",
        f"    srli    {exponent}, {value}, 10",
        f"    andi    {exponent}, {exponent}, 31",
        f"    addi    {fraction}, {exponent}, -1",
        f"    sltiu   {fraction}, {fraction}, 30",
        f"    beqz    {fraction}, {label}_edge",
        # The exponent and fraction move together for normal operands.
        f"    slli    {value}, {value}, 49",
        f"    srli    {value}, {value}, 36",
        f"    li      {exponent}, 0x38000000",
        f"    add     {value}, {value}, {exponent}",
        f"    j       {label}_sign",
        f"{label}_edge:",
        f"    andi    {fraction}, {value}, 1023",
        f"    bnez    {exponent}, {label}_special",
        f"    li      {value}, 0",
        f"    beqz    {fraction}, {label}_sign",
        f"    li      {exponent}, 113",
        f"{label}_normalize:",
        f"    andi    {value}, {fraction}, 1024",
        f"    bnez    {value}, {label}_normalized",
        f"    slli    {fraction}, {fraction}, 1",
        f"    addi    {exponent}, {exponent}, -1",
        f"    j       {label}_normalize",
        f"{label}_normalized:",
        f"    andi    {fraction}, {fraction}, 1023",
        f"    slli    {fraction}, {fraction}, 13",
        f"    slli    {exponent}, {exponent}, 23",
        f"    or      {value}, {fraction}, {exponent}",
        f"    j       {label}_sign",
        f"{label}_special:",
        f"    li      {value}, 0x7f800000",
        f"    beqz    {fraction}, {label}_sign",
        f"    andi    {exponent}, {fraction}, 512",
        f"    bnez    {exponent}, {label}_nan",
        "    csrsi   fflags, 16",
        f"{label}_nan:",
        f"    li      {value}, 0x7fc00000",
        f"    j       {label}_end",
        f"{label}_sign:",
        f"    or      {value}, {value}, {sign}",
        f"{label}_end:",
    ])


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


def _prepare_fp32_product(
    context, value: str, sign: str, exponent: str, significand: str, work: str,
    ready: str, signed: str, end: str,
) -> list[str]:
    """Extract a finite product or return the already resolved IEEE edge result."""
    label = context.new_label("fp16_product")
    zero, special, infinity = (f"{label}_{suffix}" for suffix in ("zero", "special", "inf"))
    return [
        f"    slt     {sign}, {value}, zero",
        f"    srli    {exponent}, {value}, 23",
        f"    andi    {exponent}, {exponent}, 255",
        f"    slli    {value}, {value}, 41",
        # A nonzero finite product of two binary16 values is always normal in binary32.
        f"    beqz    {exponent}, {zero}",
        f"    li      {work}, 255",
        f"    beq     {exponent}, {work}, {special}",
        f"    addi    {exponent}, {exponent}, -113",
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
        f"    li      {value}, 0x7e00",
        f"    j       {end}",
        f"{infinity}:",
        f"    li      {value}, 0x7c00",
        f"    j       {signed}",
        f"{zero}:",
        f"    li      {value}, 0",
        f"    j       {signed}",
    ]


def _round_product(
    context, value: str, sign: str, exponent: str, significand: str,
    work: str, increment: str, mode: str, increments: str, flags: str,
    ready: str, signed: str, end: str,
) -> list[str]:
    """Round a normalized exact product with guard, round and sticky bits."""
    label = context.new_label("fp16_round")
    tiny, rounded, exact, pack, overflow = (
        f"{label}_{suffix}" for suffix in ("tiny", "rounded", "exact", "pack", "overflow")
    )
    return [
        f"{ready}:",
        f"    slli    {work}, {sign}, 2",
        f"    srl     {increment}, {increments}, {work}",
        f"    andi    {increment}, {increment}, 15",
        f"    li      {work}, 30",
        f"    bge     {exponent}, {work}, {overflow}",
        f"    bltz    {exponent}, {tiny}",
        f"{rounded}:",
        f"    andi    {work}, {significand}, 15",
        f"    beqz    {work}, {exact}",
        f"    ori     {flags}, {flags}, 1",
        f"    add     {significand}, {significand}, {increment}",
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
        # Test tininess at binary16 precision with an unbounded exponent,
        # before shifting into the actual subnormal encoding.
        f"    add     {value}, {significand}, {increment}",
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
        f"    li      {value}, 0x7c00",
        f"    seqz    {work}, {increment}",
        f"    sub     {value}, {value}, {work}",
        f"{signed}:",
        f"    slli    {sign}, {sign}, 15",
        f"    or      {value}, {value}, {sign}",
        f"{end}:",
    ]


def _build_vfmul_lines(context) -> list[str]:
    instruction = context.instruction
    vd, vs2, vs1 = instruction.operands[:3]
    temps = context.temp_register_allocator
    remaining, value, sign, exponent, significand = (temps.alloc_gpr() for _ in range(5))
    work, increment, mode, increments, flags = (temps.alloc_gpr() for _ in range(5))
    lhs = temps.alloc_fpr()
    rhs = lhs if vs1 == vs2 else temps.alloc_fpr()
    setup, steps, address = _lane_addresses(context, ((vd, 2), (vs2, 2), (vs1, 2)))
    done = context.new_label("vfmul_f16_done")
    edge, ready, signed, end = (f"{done}_{tag}" for tag in ("edge", "ready", "sign", "end"))
    active = _emit_normal_product(
        value, sign, exponent, significand, work, address(vs2, 2), address(vs1, 2), edge, ready,
    )
    active.append(f"{edge}:")
    for reg, fp in {vs2: lhs, vs1: rhs}.items():
        active.append(f"    lhu     {value}, {address(reg, 2)}")
        _emit_fp16_to_fp32(active, context.new_label, value, sign, exponent, significand)
        active.append(f"    fmv.w.x {fp}, {value}")
    active.extend([
        # Finite binary16 products fit exactly in the binary32 exponent and significand.
        f"    fmul.s  {lhs}, {lhs}, {rhs}, rne",
        f"    fmv.x.w {value}, {lhs}",
        *_prepare_fp32_product(context, value, sign, exponent, significand, work, ready, signed, end),
        *_round_product(context, value, sign, exponent, significand, work, increment, mode, increments,
                        flags, ready, signed, end),
        f"    sh      {value}, {address(vd, 2)}",
    ])
    # Each byte holds the positive and negative increments for one frm value.
    packed_increments = 0x880ff00088  # RNE, RTZ, RDN, RUP, RMM, starting at the low byte.
    masked = uses_explicit_v0_mask(instruction)
    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        f"    frrm    {mode}",
        f"    slli    {work}, {mode}, 3",
        f"    li      {increments}, {packed_increments:#x}",
        f"    srl     {increments}, {increments}, {work}",
        f"    li      {flags}, 0",
        *_emit_forward_loop(context, remaining, active, steps,
                            mask_offset=context.layout.get_offset("v0") if masked else None,
                            scratch=value),
        f"    beqz    {flags}, {done}",
        f"    csrs    fflags, {flags}",
        f"{done}:",
    ]
