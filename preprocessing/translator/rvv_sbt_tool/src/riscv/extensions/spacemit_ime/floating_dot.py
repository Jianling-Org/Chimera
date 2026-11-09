# SPDX-License-Identifier: Apache-2.0
"""A100 floating dot with per-output 47-bit aligned term accumulation."""

from dataclasses import dataclass
import re

from riscv.extensions.rvv.translation.contracts import (
    InstructionSpec, InstructionValidationError, LoweringResult,
    MaskPolicy, TailPolicy, VStartPolicy,
)
from . import block


@dataclass(frozen=True)
class FloatingMode:
    slide: int


def validate(context):
    insn = context.instruction
    ops = tuple(str(op).strip().lower() for op in insn.operands)
    if len(ops) != 3 or any(re.fullmatch(r"v(?:[0-9]|[12][0-9]|3[01])", reg) is None for reg in ops):
        raise InstructionValidationError(insn, "floating IME requires vd, vs1, vs2")
    vd, a = int(ops[0][1:]), int(ops[1][1:])
    slide = context.spec.lowering_metadata.slide
    if vd % 2 or slide and a % 2:
        raise InstructionValidationError(insn, "floating destination and sliding source pairs must be even")
    sources = {ops[1], ops[2]} | ({f"v{a+1}"} if slide else set())
    if sources & {ops[0], f"v{vd+1}"}:
        raise InstructionValidationError(insn, "floating destination pair must not overlap inputs")
    if context.float_format not in {"fp16", "bf16"}:
        raise InstructionValidationError(insn, "declare source float_format=fp16 or bf16; MCPM is not user-readable")
    return (*ops, context.float_format)


def outputs(_context, plan):
    vd = int(plan.normalized_operands[0][1:])
    return frozenset((f"v{vd}", f"v{vd+1}"))


def inputs(context, plan):
    _, a, b, _fmt = plan.normalized_operands
    return outputs(context, plan) | {a, b} | (
        {f"v{int(a[1:])+1}"} if plan.spec.lowering_metadata.slide else set())


def _daz(register, exponent_mask, sign_mask):
    return [f"    li t4, {exponent_mask}", f"    vand.vx v7, {register}, t4",
            "    vmseq.vi v0, v7, 0", f"    li t4, {sign_mask}",
            f"    vand.vx v8, {register}, t4", f"    vmerge.vvm {register}, {register}, v8, v0"]


def _widen(register, destination, fmt):
    if fmt == "fp16":
        lines = ["    vsetivli zero, 8, e16, mf2, tu, mu", f"    vfwcvt.f.f.v v7, {register}"]
    else:
        lines = ["    vsetivli zero, 8, e32, m1, tu, mu", f"    vzext.vf2 v7, {register}",
                 "    vsll.vi v7, v7, 16"]
    return lines + ["    vsetivli zero, 8, e32, mf2, tu, mu", f"    vfwcvt.f.f.v {destination}, v7"]


def _term(*, initial=False):
    # Each finite nonzero term contributes only its exponent to Emax and +0
    # to the special accumulator. Preserve signed zeros, NaNs and infinities.
    # Track both infinity signs independently: a quiet NaN in the running
    # special sum must not hide a later opposite-infinity invalid operation.
    lines = ["    li t4, 63", "    vsrl.vx v11, v3, t4", "    vadd.vi v11, v11, 1",
             "    vsll.vi v5, v3, 1", "    li t4, 0xffe0000000000000", "    vmsne.vx v0, v5, t4",
             "    vmerge.vim v11, v11, 0, v0", "    vor.vv v10, v10, v11",
             "    li t4, 52", "    vsrl.vx v5, v3, t4", "    li t4, 2047", "    vand.vx v5, v5, t4",
             "    vadd.vi v6, v5, 1", "    vand.vx v6, v6, t4", "    vmsgtu.vi v0, v6, 1",
             "    vmerge.vim v6, v3, 0, v0"]
    lines += ["    vmv1r.v v1, v6"] if initial else ["    vfadd.vv v1, v1, v6"]
    return lines + ["    vmseq.vx v0, v5, t4", "    vmerge.vim v5, v5, 0, v0", "    vmaxu.vv v2, v2, v5"]


def lower(context, plan):
    vd, a, b, fmt = plan.normalized_operands
    mode = plan.spec.lowering_metadata
    sources = (a, f"v{int(a[1:])+1}") if mode.slide else (a,)
    frame = block.FrameLayout(sources, 2, temporary_registers=tuple(f"v{i}" for i in range(12)),
                              workspace_bytes=592)
    row, product, aligned, fail, done = (
        context.new_label(name) for name in ("fp_row", "fp_products", "fp_aligned", "fp_reject", "fp_done"))
    lines = block.begin(frame, vd, b, fail)
    # All actual arithmetic uses fixed RNE. Alignment conversions are RTZ;
    # their inexact flags are deliberately excluded from source-visible flags.
    lines += ["    csrr t4, fcsr", "    sd t4, 72(sp)", "    fsrmi zero, 0",
              *block.address(frame.a_offset + mode.slide * 16, "t0"),
              *block.address(frame.c_offset, "t2"), f"{row}:",
              "    vsetivli zero, 8, e32, m1, tu, mu", "    vle32.v v5, (t2)",
              *_daz("v5", 0x7f800000, 0x80000000),
              "    vsetivli zero, 8, e32, mf2, tu, mu", "    vfwcvt.f.f.v v3, v5",
              "    vsetivli zero, 8, e64, m1, tu, mu", "    vmv.v.i v2, 0", "    vmv.v.i v10, 0",
              *block.address(frame.workspace_offset, "t5"), "    vse64.v v3, (t5)",
              "    addi t5, t5, 64", *_term(initial=True),
              *block.address(frame.b_offset, "t1"), "    li t3, 8", f"{product}:",
              "    li t6, 16", "    lhu t4, 0(t0)", "    vsetivli zero, 8, e16, m1, tu, mu",
              "    vmv.v.x v6, t4", "    vlse16.v v5, (t1), t6",
              *_daz("v5", 0x7c00 if fmt == "fp16" else 0x7f80, 0x8000),
              *_daz("v6", 0x7c00 if fmt == "fp16" else 0x7f80, 0x8000),
              *_widen("v5", "v3", fmt), *_widen("v6", "v4", fmt),
              "    vsetivli zero, 8, e64, m1, tu, mu", "    vfmul.vv v3, v3, v4",
              "    vse64.v v3, (t5)", "    addi t5, t5, 64", *_term(),
              "    addi t0, t0, 2", "    addi t1, t1, 2", "    addi t3, t3, -1", f"    bnez t3, {product}",
              "    vmseq.vi v0, v10, 3", "    vcpop.m t4, v0", "    snez t4, t4", "    slli t4, t4, 4",
              "    csrs fflags, t4", "    csrr t4, fflags", "    sd t4, 0(t5)",
              # Zero-only outputs need an arbitrary finite scale exponent.
              "    vmseq.vi v0, v2, 0", "    li t4, 1023", "    vmerge.vxm v2, v2, t4, v0",
              "    li t4, 2092", "    vrsub.vx v4, v2, t4", "    li t4, 52", "    vsll.vx v4, v4, t4",
              "    vmv.v.i v9, 0", "    csrw fflags, zero",
              *block.address(frame.workspace_offset, "t5"), "    li t3, 9", f"{aligned}:",
              "    vle64.v v3, (t5)", "    li t4, 52", "    vsrl.vx v5, v3, t4", "    li t4, 2047",
              "    vand.vx v5, v5, t4", "    vmseq.vx v0, v5, t4", "    vmerge.vim v3, v3, 0, v0",
              "    vfmul.vv v3, v3, v4", "    vfcvt.rtz.x.f.v v3, v3", "    vadd.vv v9, v9, v3",
              "    addi t5, t5, 64", "    addi t3, t3, -1", f"    bnez t3, {aligned}",
              "    ld t4, 0(t5)", "    csrw fflags, t4",
              "    vfcvt.f.x.v v9, v9", "    li t4, 46", "    vsub.vx v4, v2, t4",
              "    li t4, 52", "    vsll.vx v4, v4, t4", "    vfmul.vv v9, v9, v4",
              "    vsll.vi v5, v9, 1", "    vmseq.vi v0, v5, 0", "    vmerge.vvm v9, v9, v1, v0",
              "    li t4, 52", "    vsrl.vx v5, v1, t4", "    li t4, 2047", "    vand.vx v5, v5, t4",
              "    vmseq.vx v0, v5, t4", "    vmerge.vvm v9, v9, v1, v0",
              "    vsetivli zero, 8, e32, mf2, tu, mu", "    vfncvt.f.f.w v3, v9", "    vse32.v v3, (t2)",
              "    addi t2, t2, 32", *block.address(frame.workspace_offset, "t4"), f"    bne t2, t4, {row}",
              "    ld t4, 72(sp)", "    srli t4, t4, 5", "    andi t4, t4, 7", "    csrw frm, t4",
              *block.end(frame, vd, fail, done)]
    return LoweringResult.lowered(lines)


def floating_specs():
    for slide in range(4):
        yield InstructionSpec(
            opcode=f"smt.vfwmadot{slide or ''}", category="ime-floating",
            operand_forms=("vd,vs1,vs2",), supported_sews=frozenset({8, 16, 32, 64}),
            supported_lmuls=frozenset({1}), mask_policy=MaskPolicy.FORBIDDEN,
            tail_policy=TailPolicy.NOT_APPLICABLE, vstart_policy=VStartPolicy.REQUIRE_ZERO,
            reads_old_vd=True, vtype_independent=False, validator=validate, lowerer=lower,
            target_mnemonic="vfmul.vv / vadd.vv / vfncvt.f.f.w",
            operand_order=("vd", "vs1", "vs2", "source_float_format"), signedness="floating",
            rounding_policy="per-output-47-bit-alignment-then-RNE", semantic_inputs=inputs,
            semantic_outputs=outputs, state_reads=frozenset({"fcsr"}), state_writes=frozenset({"fflags"}),
            lowering_metadata=FloatingMode(slide),
        )
