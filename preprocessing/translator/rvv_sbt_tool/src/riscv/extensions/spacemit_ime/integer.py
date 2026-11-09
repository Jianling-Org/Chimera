# SPDX-License-Identifier: Apache-2.0
"""A100 integer matrix lowering for m1 and Int8 mf4."""

from dataclasses import dataclass
import re

from riscv.extensions.rvv.translation.contracts import (
    InstructionSpec,
    InstructionValidationError,
    LoweringPlan,
    LoweringResult,
    MaskPolicy,
    TailPolicy,
    VStartPolicy,
)
from . import block


@dataclass(frozen=True)
class IntegerMode:
    signed_a: bool
    signed_b: bool
    slide: int

    def a_registers(self, vs1: str) -> tuple[str, ...]:
        return (vs1, f"v{int(vs1[1:]) + 1}") if self.slide else (vs1,)


def validate(context) -> tuple[str, ...]:
    insn = context.instruction
    mode = context.spec.lowering_metadata
    operands = tuple(str(op).strip().lower() for op in insn.operands)
    if len(operands) != 4 or operands[3] not in {"i4", "i8"}:
        raise InstructionValidationError(insn, "A100 integer IME requires vd, vs1, vs2, i4|i8")
    if mode.slide and operands[3] != "i8":
        raise InstructionValidationError(insn, "sliding-window IME supports i8 only")
    if any(re.fullmatch(r"v(?:[0-9]|[12][0-9]|3[01])", reg) is None for reg in operands[:3]):
        raise InstructionValidationError(insn, "expected vector registers v0-v31")
    vd, vs1 = (int(reg[1:]) for reg in operands[:2])
    if mode.slide and vs1 % 2:
        raise InstructionValidationError(insn, "sliding-window vs1 must be even (vs1/vs1+1)")
    sources = set(mode.a_registers(operands[1])) | {operands[2]}
    if vd % 2 or sources & {f"v{vd}", f"v{vd + 1}"}:
        raise InstructionValidationError(
            insn, "vd must be even and vd/vd+1 must not overlap sources"
        )
    return operands


def outputs(context, plan: LoweringPlan) -> frozenset[str]:
    vd = plan.normalized_operands[0]
    return frozenset((vd, f"v{int(vd[1:]) + 1}"))


def inputs(context, plan: LoweringPlan) -> frozenset[str]:
    _, vs1, vs2, _ = plan.normalized_operands
    return outputs(context, plan) | frozenset(plan.spec.lowering_metadata.a_registers(vs1)) | {vs2}


def int4_products(signed_a: bool, signed_b: bool) -> list[str]:
    # One byte contains two K elements, low nibble first. Keep v1 as the raw
    # byte vector while extracting both products, so no extra temporary is live.
    lines = [
        "    lbu t4, 0(t0)",
        "    andi t4, t4, 15",
        "    vsetivli zero, 8, e8, m1, tu, mu",
        "    vlse8.v v1, (t2), t3",
        "    vsetivli zero, 8, e32, m1, tu, mu",
        "    vzext.vf4 v2, v1",
        "    vand.vi v2, v2, 15",
    ]
    if signed_a:
        lines += ["    slli t4, t4, 60", "    srai t4, t4, 60"]
    if signed_b:
        lines += ["    vsll.vi v2, v2, 28", "    vsra.vi v2, v2, 28"]
    lines += [
        "    vmacc.vx v0, t4, v2",
        f"    {'lb' if signed_a else 'lbu'} t4, 0(t0)",
        f"    {'srai' if signed_a else 'srli'} t4, t4, 4",
        f"    {'vsext' if signed_b else 'vzext'}.vf4 v2, v1",
        f"    {'vsra' if signed_b else 'vsrl'}.vi v2, v2, 4",
        "    vmacc.vx v0, t4, v2",
    ]
    return lines


def _int8_dot(
    frame: block.FrameLayout,
    mode: IntegerMode,
    inner: str,
    accumulator: str,
    direct: bool,
    native_sources: tuple[str, str] | None = None,
) -> list[str]:
    # Transpose both byte matrices once. Each K then supplies two packed words
    # of A rows and B columns; scalar word loads avoid short vector loads.
    lines = [
        "    li t3, 128",
        "    vsetvli zero, t3, e8, m1, tu, mu",
        "    vid.v v0",
        "    vand.vi v1, v0, 7",
        "    vsll.vi v1, v1, 4",
        "    vsrl.vi v0, v0, 3",
        "    vor.vv v0, v0, v1",
    ]
    if native_sources is None:
        a_source, b_source, a_target = "v2", "v2", "v3"
        lines += [f"    addi t0, sp, {frame.a_offset + mode.slide * 16}", "    vl1re8.v v2, (t0)"]
    else:
        a_source, b_source = native_sources
        # Index setup only changes v0/v1. Avoid gather's source/destination
        # overlap while consuming A before either temporary is overwritten.
        a_target = "v3" if a_source == "v2" else "v2"
    lines += [
        f"    vrgather.vv {a_target}, {a_source}, v0",
        f"    addi t0, sp, {frame.a_offset}",
        f"    vs1r.v {a_target}, (t0)",
        f"    addi t1, sp, {frame.b_offset}",
    ]
    if native_sources is None:
        lines.append("    vl1re8.v v2, (t1)")
    lines += [
        f"    vrgather.vv v3, {b_source}, v0",
        "    vs1r.v v3, (t1)",
        "    li t3, 32",
        "    vsetvli zero, t3, e32, m1, tu, mu",
        "    vid.v v1",
        "    vand.vi v2, v1, 3",
        "    vxor.vi v2, v2, 3",
        "    vsll.vi v2, v2, 3",
        "    vsrl.vi v1, v1, 3",
        "    vxor.vi v1, v1, 3",
        "    vsll.vi v1, v1, 3",
        "    vid.v v3",
        "    vand.vi v3, v3, 4",
        "    vmsne.vi v0, v3, 0",
    ]
    if not direct:
        lines += [f"    addi t2, sp, {frame.c_offset}", "    vl2re32.v v4, (t2)"]
    # v1 selects A's row byte, v2 selects B's column byte, and v0 selects
    # B's upper word. A left shift by 24-byte_offset followed by a right
    # shift extends each byte to e32 before the modulo-2^32 MACs.
    # Keep both A groups live so the three extraction chains can overlap.
    # t5 is free after B's merge; v7 is protected by this instruction's frame.
    lines += [
        "    li t3, 16",
        f"{inner}:",
        "    lw t4, 0(t1)",
        "    lw t5, 4(t1)",
        "    vmv.v.x v6, t4",
        "    vmerge.vxm v6, v6, t5, v0",
        "    lw t4, 0(t0)",
        "    lw t5, 4(t0)",
        "    vmv.v.x v3, t4",
        "    vmv.v.x v7, t5",
        "    vsll.vv v6, v6, v2",
        "    vsll.vv v3, v3, v1",
        "    vsll.vv v7, v7, v1",
        f"    {'vsra' if mode.signed_b else 'vsrl'}.vi v6, v6, 24",
        f"    {'vsra' if mode.signed_a else 'vsrl'}.vi v3, v3, 24",
        f"    {'vsra' if mode.signed_a else 'vsrl'}.vi v7, v7, 24",
        f"    vmacc.vv {accumulator}, v3, v6",
        f"    vmacc.vv v{int(accumulator[1:]) + 1}, v7, v6",
    ]
    lines += [
        "    addi t0, t0, 8",
        "    addi t1, t1, 8",
        "    addi t3, t3, -1",
        f"    bnez t3, {inner}",
    ]
    if not direct:
        lines.append("    vs2r.v v4, (t2)")
    return lines


def _lower_m1(context, plan: LoweringPlan) -> LoweringResult:
    vd, vs1, vs2, dtype = plan.normalized_operands
    mode = plan.spec.lowering_metadata
    temporaries = tuple(f"v{i}" for i in range(8 if dtype == "i8" else 3))
    destination = outputs(context, plan)
    direct = dtype == "i8" and destination.isdisjoint(temporaries)
    saved_gprs = block.GPRS
    if dtype == "i8":
        # Direct MACs never borrow v4/v5 or t2. Output registers are committed
        # from C slots on the other path, so restoring their old values is redundant.
        temporaries = tuple(
            reg
            for reg in temporaries
            if reg not in destination and (not direct or reg not in {"v4", "v5"})
        )
        saved_gprs = tuple(reg for reg in block.GPRS if reg != "t6" and (not direct or reg != "t2"))
    frame = block.FrameLayout(
        mode.a_registers(vs1),
        destination_count=0 if direct else 2,
        temporary_registers=temporaries,
        saved_gprs=saved_gprs,
    )
    # These sources survive index setup and A's gather; all other operand
    # relationships keep the complete source snapshots, including sliding A.
    direct_inputs = (
        dtype == "i8"
        and direct
        and not mode.slide
        and vs1 in {"v2", "v3"}
        and vs2 not in {"v0", "v1", "v2", "v3"}
    )
    row, inner, fail, done = (context.new_label(name) for name in ("row", "k", "reject", "done"))
    lines = block.begin(
        frame, vd, vs2, fail, snapshot_destination=not direct, snapshot_sources=not direct_inputs
    )
    if dtype == "i8":
        lines += _int8_dot(
            frame,
            mode,
            inner,
            vd if direct else "v4",
            direct,
            (vs1, vs2) if direct_inputs else None,
        )
    else:
        lines += [
            f"    addi t0, sp, {frame.a_offset}",
            f"    addi t1, sp, {frame.c_offset}",
            "    li t3, 16",
            "    li t6, 8",
            f"{row}:",
            "    vsetivli zero, 8, e32, m1, tu, mu",
            "    vle32.v v0, (t1)",
            f"    addi t2, sp, {frame.b_offset}",
            "    li t5, 16",
            f"{inner}:",
            *int4_products(mode.signed_a, mode.signed_b),
            "    addi t0, t0, 1",
            "    addi t2, t2, 1",
            "    addi t5, t5, -1",
            f"    bnez t5, {inner}",
            "    vse32.v v0, (t1)",
            "    addi t1, t1, 32",
            "    addi t6, t6, -1",
            f"    bnez t6, {row}",
        ]
    lines += block.end(frame, vd, fail, done, writeback_destination=not direct)
    # The block restores all borrowed physical state. Only vd/vd+1 escape.
    return LoweringResult.lowered(lines)


def _lower_mf4(context, plan: LoweringPlan) -> LoweringResult:
    vd, vs1, vs2, _dtype = plan.normalized_operands
    mode = plan.spec.lowering_metadata
    frame = block.FrameLayout(mode.a_registers(vs1), destination_count=2)
    row, inner, next_row, fail, done = (
        context.new_label(name)
        for name in ("mf4_row", "mf4_k", "mf4_next_row", "mf4_reject", "mf4_done")
    )
    lines = block.begin(frame, vd, vs2, fail, lmul_code=6)
    if mode.slide:
        # mf4 concatenates the low 32 bytes of each A register, skipping their
        # physical tails. Only the private snapshot is compacted, before use.
        for offset in range(0, 32, 8):
            lines += [
                f"    ld t4, {frame.a_offset + 128 + offset}(sp)",
                f"    sd t4, {frame.a_offset + 32 + offset}(sp)",
            ]
    lines += [
        f"    addi t0, sp, {frame.a_offset + mode.slide * 8}",
        f"    addi t1, sp, {frame.c_offset}",
        "    li t6, 4",
        f"{row}:",
        "    vsetivli zero, 4, e32, m1, tu, mu",
        "    vle32.v v0, (t1)",
        f"    addi t2, sp, {frame.b_offset}",
        "    li t3, 8",
        "    li t5, 8",
        f"{inner}:",
        f"    {'lb' if mode.signed_a else 'lbu'} t4, 0(t0)",
        "    vsetivli zero, 4, e8, m1, tu, mu",
        "    vlse8.v v1, (t2), t3",
        "    vsetivli zero, 4, e32, m1, tu, mu",
        f"    {'vsext' if mode.signed_b else 'vzext'}.vf4 v2, v1",
        "    vmacc.vx v0, t4, v2",
        "    addi t0, t0, 1",
        "    addi t2, t2, 1",
        "    addi t5, t5, -1",
        f"    bnez t5, {inner}",
        "    vse32.v v0, (t1)",
        "    addi t1, t1, 16",
        "    addi t6, t6, -1",
        "    li t4, 2",
        f"    bne t6, t4, {next_row}",
        # Two rows occupy each destination's low 32 bytes. The high 96 bytes
        # retain their original snapshot and must not become contiguous C.
        "    addi t1, t1, 96",
        f"{next_row}:",
        f"    bnez t6, {row}",
        *block.end(frame, vd, fail, done),
    ]
    return LoweringResult.lowered(lines)


def lower(context, plan: LoweringPlan) -> LoweringResult:
    if plan.normalized_operands[3] != "i8":
        return _lower_m1(context, plan)
    m1, mf4_restore, mf4, done = (
        context.new_label(name) for name in ("m1", "mf4_restore", "mf4", "mode_done")
    )
    # Return sp and both dispatch temporaries to their incoming values before
    # entering either independent frame. No source state survives a block.
    restore = ["    ld t0, 0(sp)", "    ld t1, 8(sp)", "    addi sp, sp, 16"]
    lines = [
        "    addi sp, sp, -16",
        "    sd t0, 0(sp)",
        "    sd t1, 8(sp)",
        "    csrr t0, vtype",
        "    andi t0, t0, 7",
        "    li t1, 6",
        f"    beq t0, t1, {mf4_restore}",
        *restore,
        f"{m1}:",
        *_lower_m1(context, plan).assembly_lines,
        f"    j {done}",
        f"{mf4_restore}:",
        *restore,
        f"{mf4}:",
        *_lower_mf4(context, plan).assembly_lines,
        f"{done}:",
    ]
    return LoweringResult.lowered(lines)


def integer_specs():
    for slide in range(4):
        for suffix, signed_a, signed_b in (
            ("", True, True),
            ("u", False, False),
            ("us", False, True),
            ("su", True, False),
        ):
            yield InstructionSpec(
                opcode=f"smt.vmadot{slide if slide else ''}{suffix}",
                category="ime-integer",
                operand_forms=(("vd,vs1,vs2,i8",) if slide else ("vd,vs1,vs2,i4", "vd,vs1,vs2,i8")),
                supported_sews=frozenset({8, 16, 32, 64}),
                supported_lmuls=frozenset({1, 0.25}),
                mask_policy=MaskPolicy.FORBIDDEN,
                tail_policy=TailPolicy.NOT_APPLICABLE,
                vstart_policy=VStartPolicy.REQUIRE_ZERO,
                reads_old_vd=True,
                vtype_independent=False,
                validator=validate,
                lowerer=lower,
                target_mnemonic="vmacc.vv" if slide else "vmacc.vx / vmacc.vv",
                operand_order=("vd", "vs1", "vs2", "dtype"),
                signedness=f"A={'signed' if signed_a else 'unsigned'},B={'signed' if signed_b else 'unsigned'}",
                rounding_policy="integer-modulo-2^32",
                semantic_inputs=inputs,
                semantic_outputs=outputs,
                lowering_metadata=IntegerMode(signed_a, signed_b, slide),
            )
