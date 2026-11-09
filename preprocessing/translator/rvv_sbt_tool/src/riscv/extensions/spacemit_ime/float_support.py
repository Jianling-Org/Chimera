# SPDX-License-Identifier: Apache-2.0
"""Integer rounding and exact source-format decoding for A100 floating IME."""

from dataclasses import dataclass

from . import block

NX, UF, OF, NV = 1, 2, 4, 16


@dataclass(frozen=True)
class FloatFormat:
    exponent_bits: int
    fraction_bits: int

    @property
    def width(self):
        return 1 + self.exponent_bits + self.fraction_bits

    @property
    def bias(self):
        return (1 << (self.exponent_bits - 1)) - 1

    @property
    def exponent_mask(self):
        return (1 << self.exponent_bits) - 1

    @property
    def canonical_nan(self):
        return (self.exponent_mask << self.fraction_bits) | (1 << (self.fraction_bits - 1))


FP16 = FloatFormat(5, 10)
BF16 = FloatFormat(8, 7)
FORMATS = {"fp16": FP16, "bf16": BF16}


@dataclass(frozen=True)
class RoundSlots:
    """Unsigned magnitude (<2**63), signed LSB exponent, sign, output and flags.

    All offsets are relative to sp. The leaf preserves t6 as its return link;
    t0-t5 are scratch. Flags are per-result input/output, not the caller's
    accumulated architectural fflags. scratch holds the rounding quantum.
    """

    magnitude: int
    exponent: int
    sign: int
    bits: int
    flags: int
    scratch: int


def load(register, offset):
    if -2048 <= offset <= 2047:
        return [f"    ld {register}, {offset}(sp)"]
    return [*block.address(offset, register=register), f"    ld {register}, 0({register})"]


def store(register, offset, scratch="t5"):
    if -2048 <= offset <= 2047:
        return [f"    sd {register}, {offset}(sp)"]
    if register == scratch:
        raise ValueError("address scratch must differ from stored value")
    return [*block.address(offset, register=scratch), f"    sd {register}, 0({scratch})"]


def decode16_to_f64(destination, source_format, new_label):
    """Decode raw t0 to a scalar F64 register, flushing source subnormals.

    The conversion uses integer bits, preserving source NaN signaling state
    for the subsequent FMA. It does not itself update any floating flags.
    t0-t5 are scratch; t6 and other FPRs survive.
    """
    fmt = FORMATS[source_format]
    zero, special, commit, done = (
        new_label(name) for name in ("daz_zero", "decode_special", "decode_commit", "decode_done")
    )
    return [
        "    srli t1, t0, 15",
        "    slli t1, t1, 63",
        f"    andi t2, t0, {(1 << fmt.fraction_bits) - 1}",
        f"    srli t3, t0, {fmt.fraction_bits}",
        f"    andi t3, t3, {fmt.exponent_mask}",
        f"    beqz t3, {zero}",
        f"    li t4, {fmt.exponent_mask}",
        f"    beq t3, t4, {special}",
        f"    addi t3, t3, {1023 - fmt.bias}",
        "    slli t3, t3, 52",
        f"    j {commit}",
        f"{special}:",
        "    li t3, 0x7ff0000000000000",
        f"{commit}:",
        f"    slli t2, t2, {52 - fmt.fraction_bits}",
        "    or t1, t1, t2",
        "    or t1, t1, t3",
        f"    fmv.d.x {destination}, t1",
        f"    j {done}",
        f"{zero}:",
        f"    fmv.d.x {destination}, t1",
        f"{done}:",
    ]


def round_rne_leaf(label, fmt, slots, new_label):
    """Emit a local leaf rounding sign*magnitude*2**exponent once with RNE.

    Integer magnitude and source exponent are exact, or are a round-to-odd
    intermediate with more precision/range than the destination. Tininess is
    detected after rounding. No floating instructions or external calls occur.
    """
    (
        zero,
        leading_loop,
        quantum_ready,
        left,
        rounded,
        increment,
        tiny_zero,
        result_leading_loop,
        subnormal,
        normal_sig,
        overflow,
        finish,
    ) = (
        new_label(name)
        for name in (
            "round_zero",
            "round_leading",
            "round_quantum",
            "round_left",
            "round_rounded",
            "round_increment",
            "round_tiny_zero",
            "round_result_leading",
            "round_subnormal",
            "round_normal_sig",
            "round_overflow",
            "round_finish",
        )
    )
    minimum_quantum = 1 - fmt.bias - fmt.fraction_bits
    lines = [
        f"{label}:",
        *load("t0", slots.magnitude),
        *load("t1", slots.exponent),
        *load("t2", slots.sign),
        *load("t3", slots.flags),
        f"    beqz t0, {zero}",
        "    mv t4, t0",
        "    li t5, -1",
        f"{leading_loop}:",
        "    addi t5, t5, 1",
        "    srli t4, t4, 1",
        f"    bnez t4, {leading_loop}",
        "    add t4, t1, t5",
        f"    addi t4, t4, {-fmt.fraction_bits}",
        f"    li t5, {minimum_quantum}",
        f"    bge t4, t5, {quantum_ready}",
        "    mv t4, t5",
        f"{quantum_ready}:",
        *store("t4", slots.scratch),
        "    sub t5, t4, t1",
        f"    blez t5, {left}",
        "    li t4, 64",
        f"    bgeu t5, t4, {tiny_zero}",
        "    li t4, 1",
        "    sll t4, t4, t5",
        "    addi t4, t4, -1",
        "    and t1, t0, t4",
        "    srl t0, t0, t5",
        f"    beqz t1, {rounded}",
        "    ori t3, t3, 1",
        "    addi t5, t5, -1",
        "    li t4, 1",
        "    sll t5, t4, t5",
        f"    bltu t5, t1, {increment}",
        f"    bne t1, t5, {rounded}",
        "    andi t4, t0, 1",
        f"    beqz t4, {rounded}",
        f"{increment}:",
        "    addi t0, t0, 1",
        f"    j {rounded}",
        f"{left}:",
        "    neg t5, t5",
        "    sll t0, t0, t5",
        f"{rounded}:",
        f"    beqz t0, {tiny_zero}",
        "    mv t1, t0",
        "    li t5, -1",
        f"{result_leading_loop}:",
        "    addi t5, t5, 1",
        "    srli t1, t1, 1",
        f"    bnez t1, {result_leading_loop}",
        *load("t4", slots.scratch),
        "    add t5, t5, t4",
        f"    li t1, {fmt.bias}",
        f"    blt t1, t5, {overflow}",
        f"    li t1, {1 - fmt.bias}",
        f"    blt t5, t1, {subnormal}",
        f"    li t1, {1 << (fmt.fraction_bits + 1)}",
        f"    bltu t0, t1, {normal_sig}",
        "    srli t0, t0, 1",
        f"{normal_sig}:",
        f"    li t1, {(1 << fmt.fraction_bits) - 1}",
        "    and t0, t0, t1",
        f"    addi t5, t5, {fmt.bias}",
        f"    slli t5, t5, {fmt.fraction_bits}",
        "    or t0, t0, t5",
        f"    j {finish}",
        f"{subnormal}:",
        "    andi t1, t3, 1",
        f"    beqz t1, {finish}",
        "    ori t3, t3, 2",
        f"    j {finish}",
        f"{tiny_zero}:",
        "    li t0, 0",
        "    ori t3, t3, 3",
        f"    j {finish}",
        f"{overflow}:",
        f"    li t0, {fmt.exponent_mask << fmt.fraction_bits}",
        "    ori t3, t3, 5",
        f"    j {finish}",
        f"{zero}:",
        "    li t0, 0",
        f"{finish}:",
        f"    slli t2, t2, {fmt.width - 1}",
        "    or t0, t0, t2",
        *store("t0", slots.bits),
        *store("t3", slots.flags),
        "    jr t6",
    ]
    return lines
