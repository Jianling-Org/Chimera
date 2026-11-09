# SPDX-License-Identifier: Apache-2.0
"""Scaled Int4/Int8 matrix instructions with explicit source float format."""

from dataclasses import dataclass
import re

from riscv.extensions.rvv.translation.contracts import (
    InstructionSpec,
    InstructionValidationError,
    LoweringResult,
    MaskPolicy,
    TailPolicy,
    VStartPolicy,
)
from . import block
from .integer import int4_products
from . import float_support as floating


@dataclass(frozen=True)
class ScaledMode:
    signed_a: bool
    signed_b: bool


def validate(context):
    insn = context.instruction
    operands = tuple(str(op).strip().lower() for op in insn.operands)
    if len(operands) != 6 or operands[-1] not in {"i4", "i8"}:
        raise InstructionValidationError(
            insn, "scaled IME requires vd, vs1, vs2, v0|v1, imm3, i4|i8"
        )
    if any(re.fullmatch(r"v(?:[0-9]|[12][0-9]|3[01])", value) is None for value in operands[:3]):
        raise InstructionValidationError(insn, "expected vector registers v0-v31")
    if operands[3] not in {"v0", "v1"}:
        raise InstructionValidationError(insn, "scaled IME scale source must be v0 or v1")
    if operands[0] in operands[1:4]:
        raise InstructionValidationError(
            insn, "scaled destination must not overlap inputs or scale"
        )
    try:
        immediate = int(operands[4], 0)
    except ValueError:
        raise InstructionValidationError(insn, "scaled immediate must be in [0, 7]") from None
    if not 0 <= immediate <= 7:
        raise InstructionValidationError(insn, "scaled immediate must be in [0, 7]")
    source_format = context.float_format
    if source_format not in {"fp16", "bf16"}:
        raise InstructionValidationError(
            insn, "scaled IME requires explicit float_format='fp16' or 'bf16'"
        )
    return (*operands[:4], str(immediate), operands[-1], source_format)


def inputs(_context, plan):
    vd, a, b, scale, _imm, _dtype, _fmt = plan.normalized_operands
    return frozenset((vd, a, b, scale))


def outputs(_context, plan):
    return frozenset((plan.normalized_operands[0],))


def _dot_body(frame, mode, bits, row, inner):
    lines = [
        *block.address(frame.a_offset),
        *block.address(frame.workspace_offset, register="t1"),
        "    li t6, 8",
        f"{row}:",
        "    vsetivli zero, 8, e32, m1, tu, mu",
        "    vmv.v.i v0, 0",
        *block.address(frame.b_offset, register="t2"),
        "    li t3, 16",
        "    li t5, 16",
        f"{inner}:",
    ]
    if bits == 8:
        lines += [
            f"    {'lb' if mode.signed_a else 'lbu'} t4, 0(t0)",
            "    vsetivli zero, 8, e8, m1, tu, mu",
            "    vlse8.v v1, (t2), t3",
            "    vsetivli zero, 8, e32, m1, tu, mu",
            f"    {'vsext' if mode.signed_b else 'vzext'}.vf4 v2, v1",
            "    vmacc.vx v0, t4, v2",
        ]
    else:
        lines += int4_products(mode.signed_a, mode.signed_b)
    return lines + [
        "    addi t0, t0, 1",
        "    addi t2, t2, 1",
        "    addi t5, t5, -1",
        f"    bnez t5, {inner}",
        "    vse32.v v0, (t1)",
        "    addi t1, t1, 32",
        "    addi t6, t6, -1",
        f"    bnez t6, {row}",
    ]


def _convert_leaf(context, label, round_label, slots, dot_slot, scale_slot, c_slot, source_format):
    fmt = floating.FORMATS[source_format]
    no_jam, normal, finite, special, infinity, special_done = (
        context.new_label(name)
        for name in (
            "hp_no_jam",
            "hp_f32_normal",
            "hp_f32_finite",
            "hp_f32_special",
            "hp_inf",
            "hp_special_done",
        )
    )
    lines = [
        f"{label}:",
        "    csrwi fflags, 0",
        *floating.load("t0", dot_slot),
        "    fcvt.d.w ft0, t0",
        *floating.load("t0", scale_slot),
        *floating.decode16_to_f64("ft1", source_format, context.new_label),
        *floating.load("t0", c_slot),
        *floating.decode16_to_f64("ft2", source_format, context.new_label),
        # The dot and decoded operands are exact F64 values. RTZ followed
        # by odd jamming keeps a tiny addend's direction across narrowing.
        "    fmadd.d ft0, ft0, ft1, ft2, rtz",
        "    csrr t0, fflags",
        "    andi t0, t0, 1",
        f"    beqz t0, {no_jam}",
        "    fmv.x.d t0, ft0",
        "    ori t0, t0, 1",
        "    fmv.d.x ft0, t0",
        f"{no_jam}:",
        "    vsetivli zero, 1, e64, m1, tu, mu",
        "    vfmv.s.f v0, ft0",
        "    vsetivli zero, 1, e32, mf2, tu, mu",
        "    vfncvt.rod.f.f.w v1, v0",
        "    vmv.x.s t0, v1",
        "    csrr t3, fflags",
        # F32 overflow necessarily overflows either 16-bit destination.
        # Final tininess is determined by the integer destination rounder.
        "    andi t3, t3, 21",
        *floating.store("t3", slots.flags),
        "    srliw t1, t0, 23",
        "    andi t1, t1, 255",
        "    li t4, 255",
        f"    beq t1, t4, {special}",
        "    srliw t2, t0, 31",
        *floating.store("t2", slots.sign),
        "    li t4, 0x7fffff",
        "    and t4, t0, t4",
        f"    bnez t1, {normal}",
        "    li t1, 1",
        f"    j {finite}",
        f"{normal}:",
        "    li t5, 0x800000",
        "    or t4, t4, t5",
        f"{finite}:",
        "    addi t1, t1, -150",
        *floating.store("t4", slots.magnitude),
        *floating.store("t1", slots.exponent),
        f"    j {round_label}",
        f"{special}:",
        "    srliw t2, t0, 31",
        "    slli t2, t2, 15",
        "    li t4, 0x7fffff",
        "    and t0, t0, t4",
        f"    beqz t0, {infinity}",
        f"    li t0, {fmt.canonical_nan}",
        f"    j {special_done}",
        f"{infinity}:",
        f"    li t0, {fmt.exponent_mask << fmt.fraction_bits}",
        "    or t0, t0, t2",
        f"{special_done}:",
        *floating.store("t0", slots.bits),
        "    jr t6",
    ]
    return lines


def lower(context, plan):
    vd, a, b, scale, immediate, dtype, source_format = plan.normalized_operands
    mode = plan.spec.lowering_metadata
    frame = block.FrameLayout((a, scale), 1, workspace_bytes=400)
    work = frame.workspace_offset
    index, original_fcsr, raised = work + 256, work + 264, work + 272
    saved_fprs = tuple(work + 280 + 8 * i for i in range(3))
    dot_slot, scale_slot, c_slot = work + 304, work + 312, work + 320
    slots = floating.RoundSlots(
        work + 328, work + 336, work + 344, work + 352, work + 360, work + 368
    )
    row, inner, cell, convert, round_label, fail, body_done, done = (
        context.new_label(name)
        for name in (
            "hp_row",
            "hp_k",
            "hp_cell",
            "hp_convert",
            "hp_round",
            "hp_reject",
            "hp_body_done",
            "hp_done",
        )
    )
    lines = block.begin(frame, vd, b, fail)
    lines += _dot_body(frame, mode, 4 if dtype == "i4" else 8, row, inner)
    lines += [
        "    csrr t0, fcsr",
        *floating.store("t0", original_fcsr),
        *floating.store("zero", raised),
        *floating.store("zero", index),
    ]
    for i, offset in enumerate(saved_fprs):
        lines.append(f"    fsd ft{i}, {offset}(sp)")
    lines += [
        f"{cell}:",
        *floating.load("t0", index),
        "    slli t1, t0, 2",
        *block.address(work, register="t2"),
        "    add t2, t2, t1",
        "    lw t1, 0(t2)",
        *floating.store("t1", dot_slot),
        "    andi t1, t0, 7",
        "    slli t1, t1, 1",
        *block.address(frame.a_offset + 128 + int(immediate) * 16, register="t2"),
        "    add t2, t2, t1",
        "    lhu t1, 0(t2)",
        *floating.store("t1", scale_slot),
        "    slli t1, t0, 1",
        *block.address(frame.c_offset, register="t2"),
        "    add t2, t2, t1",
        "    lhu t1, 0(t2)",
        *floating.store("t1", c_slot),
        f"    jal t6, {convert}",
        *floating.load("t0", index),
        "    slli t1, t0, 1",
        *block.address(frame.c_offset, register="t2"),
        "    add t2, t2, t1",
        *floating.load("t1", slots.bits),
        "    sh t1, 0(t2)",
        *floating.load("t1", raised),
        *floating.load("t2", slots.flags),
        "    or t1, t1, t2",
        *floating.store("t1", raised),
        "    addi t0, t0, 1",
        *floating.store("t0", index),
        "    li t1, 64",
        f"    bne t0, t1, {cell}",
    ]
    for i, offset in enumerate(saved_fprs):
        lines.append(f"    fld ft{i}, {offset}(sp)")
    lines += [
        *floating.load("t0", original_fcsr),
        *floating.load("t1", raised),
        "    or t0, t0, t1",
        "    csrw fcsr, t0",
        *block.end(frame, vd, fail, body_done),
        f"    j {done}",
        *_convert_leaf(
            context, convert, round_label, slots, dot_slot, scale_slot, c_slot, source_format
        ),
        *floating.round_rne_leaf(
            round_label, floating.FORMATS[source_format], slots, context.new_label
        ),
        f"{done}:",
    ]
    return LoweringResult.lowered(lines)


def scaled_specs():
    for suffix, sa, sb in (
        ("", True, True),
        ("u", False, False),
        ("us", False, True),
        ("su", True, False),
    ):
        yield InstructionSpec(
            opcode=f"smt.vmadot{suffix}.hp",
            category="ime-scaled",
            operand_forms=("vd,vs1,vs2,vscale,imm3,i4", "vd,vs1,vs2,vscale,imm3,i8"),
            supported_sews=frozenset({8, 16, 32, 64}),
            supported_lmuls=frozenset({1}),
            mask_policy=MaskPolicy.FORBIDDEN,
            tail_policy=TailPolicy.NOT_APPLICABLE,
            vstart_policy=VStartPolicy.REQUIRE_ZERO,
            reads_old_vd=True,
            vtype_independent=False,
            validator=validate,
            lowerer=lower,
            target_mnemonic="vmacc.vx / fmadd.d / vfncvt.rod.f.f.w",
            operand_order=("vd", "vs1", "vs2", "vscale", "imm3", "dtype", "float_format"),
            signedness=f"A={'signed' if sa else 'unsigned'},B={'signed' if sb else 'unsigned'}",
            rounding_policy="DAZ inputs; fused RNE to explicit fp16/bf16",
            semantic_inputs=inputs,
            semantic_outputs=outputs,
            state_reads=frozenset({"fcsr"}),
            state_writes=frozenset({"fflags"}),
            lowering_metadata=ScaledMode(sa, sb),
        )
