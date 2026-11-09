# SPDX-License-Identifier: Apache-2.0
"""A100 structured 2:4 sparse integer matrix instructions."""

from dataclasses import dataclass
import re

from riscv.extensions.rvv.translation.contracts import (
    InstructionSpec, InstructionValidationError, LoweringResult,
    MaskPolicy, TailPolicy, VStartPolicy,
)
from . import block


_PAIRS = {mask: tuple(i for i in range(4) if mask & (1 << i))
          for mask in range(16) if mask.bit_count() == 2}
_VALID = sum(1 << mask for mask in _PAIRS)
_INDICES = tuple(sum(pair[index] << (2 * mask) for mask, pair in _PAIRS.items())
                 for index in range(2))


@dataclass(frozen=True)
class SparseMode:
    signed_a: bool
    signed_b: bool


def validate(context):
    insn = context.instruction
    operands = tuple(str(op).strip().lower() for op in insn.operands)
    if len(operands) != 6 or operands[-1] not in {"i4", "i8"}:
        raise InstructionValidationError(insn, "sparse IME requires vd, vs1, vs2, v0|v1, imm2, i4|i8")
    if any(re.fullmatch(r"v(?:[0-9]|[12][0-9]|3[01])", reg) is None for reg in operands[:3]):
        raise InstructionValidationError(insn, "expected vector registers v0-v31")
    if operands[3] not in {"v0", "v1"}:
        raise InstructionValidationError(insn, "sparse mask must be v0 or v1")
    vd, a = int(operands[0][1:]), int(operands[1][1:])
    if vd % 2 or a % 2:
        raise InstructionValidationError(insn, "sparse vd and vs1 must be even register-pair starts")
    source = {operands[1], f"v{a+1}", operands[2], operands[3]}
    if source & {operands[0], f"v{vd+1}"}:
        raise InstructionValidationError(insn, "sparse destination pair must not overlap inputs or mask")
    try:
        imm = int(operands[4], 0)
    except ValueError:
        raise InstructionValidationError(insn, "sparse mask segment must be an integer") from None
    if not 0 <= imm < (2 if operands[-1] == "i4" else 4):
        raise InstructionValidationError(insn, "sparse mask segment is reserved for this data type")
    return (*operands[:4], str(imm), operands[-1])


def outputs(_context, plan):
    vd = int(plan.normalized_operands[0][1:])
    return frozenset((f"v{vd}", f"v{vd+1}"))


def inputs(context, plan):
    _, a, b, mask, _imm, _dtype = plan.normalized_operands
    return outputs(context, plan) | {a, f"v{int(a[1:])+1}", b, mask}


def lower(context, plan):
    vd, a, b, mask, immediate, dtype = plan.normalized_operands
    mode = plan.spec.lowering_metadata
    bits = 4 if dtype == "i4" else 8
    groups = 64 // bits
    mask_stride = groups // 2
    frame = block.FrameLayout((a, f"v{int(a[1:])+1}", mask), 2,
                              temporary_registers=tuple(f"v{i}" for i in range(7)))
    row, inner, fail, done = (context.new_label(name) for name in ("sparse_row", "sparse_group", "sparse_reject", "sparse_done"))
    mask_offset = frame.a_offset + 256 + int(immediate) * 8 * mask_stride
    lines = block.begin(frame, vd, b, fail)
    lines += [f"    addi t0, sp, {frame.a_offset}", f"    addi t1, sp, {frame.c_offset}", f"{row}:",
              "    vsetivli zero, 8, e32, m1, tu, mu", "    vle32.v v0, (t1)",
              f"    addi t2, sp, {frame.b_offset}", f"    addi t3, sp, {mask_offset}",
              f"    li t5, {groups}", f"{inner}:"]
    # Four dense A elements form a lookup vector. The packed mask tables hold
    # two-bit indices; an independent validity factor zeroes undefined masks.
    lines += [f"    {'lhu' if bits == 4 else 'lw'} t4, 0(t0)", "    vmv.v.x v3, t4",
              "    vid.v v4", "    vand.vi v4, v4, 3", f"    vxor.vi v4, v4, {32//bits-1}",
              f"    vsll.vi v4, v4, {2 if bits == 4 else 3}", "    vsll.vv v3, v3, v4",
              f"    {'vsra' if mode.signed_a else 'vsrl'}.vi v3, v3, {32-bits}",
              f"    li t6, {mask_stride}", "    vsetivli zero, 8, e8, m1, tu, mu",
              "    vlse8.v v4, (t3), t6", "    vsetivli zero, 8, e32, m1, tu, mu",
              "    vzext.vf4 v1, v4", "    andi t6, t5, 1", "    slli t6, t6, 2",
              "    vsrl.vx v1, v1, t6", "    vand.vi v1, v1, 15",
              f"    li t4, {_VALID}", "    vmv.v.x v5, t4", "    vsrl.vv v5, v5, v1", "    vand.vi v5, v5, 1"]
    for pair, table in enumerate(_INDICES):
        lines += ["    vsll.vi v4, v1, 1", f"    li t4, {table}", "    vmv.v.x v2, t4",
                  "    vsrl.vv v2, v2, v4", "    vand.vi v2, v2, 3",
                  "    vrgather.vv v6, v3, v2", "    vmul.vv v6, v6, v5", "    li t6, 16"]
        pointer = "t2"
        if pair and bits == 8:
            lines.append("    addi t4, t2, 1")
            pointer = "t4"
        lines += ["    vsetivli zero, 8, e8, m1, tu, mu", f"    vlse8.v v4, ({pointer}), t6",
                  "    vsetivli zero, 8, e32, m1, tu, mu"]
        if bits == 8:
            lines.append(f"    {'vsext' if mode.signed_b else 'vzext'}.vf4 v2, v4")
        else:
            lines += ["    vzext.vf4 v2, v4", f"    vsll.vi v2, v2, {28-4*pair}",
                      f"    {'vsra' if mode.signed_b else 'vsrl'}.vi v2, v2, 28"]
        lines.append("    vmacc.vv v0, v6, v2")
    lines += [f"    addi t0, t0, {bits//2}", f"    addi t2, t2, {bits//4}",
              "    andi t4, t5, 1", "    add t3, t3, t4", "    addi t5, t5, -1", f"    bnez t5, {inner}",
              "    vse32.v v0, (t1)", "    addi t1, t1, 32", f"    addi t4, sp, {frame.size}",
              f"    bne t1, t4, {row}", *block.end(frame, vd, fail, done)]
    return LoweringResult.lowered(lines)


def sparse_specs():
    for suffix, sa, sb in (("", True, True), ("u", False, False),
                           ("us", False, True), ("su", True, False)):
        yield InstructionSpec(
            opcode=f"smt.vmadot{suffix}.sp", category="ime-sparse",
            operand_forms=("vd,vs1,vs2,vmask,imm2,i4", "vd,vs1,vs2,vmask,imm2,i8"),
            supported_sews=frozenset({8, 16, 32, 64}), supported_lmuls=frozenset({1}),
            mask_policy=MaskPolicy.FORBIDDEN, tail_policy=TailPolicy.NOT_APPLICABLE,
            vstart_policy=VStartPolicy.REQUIRE_ZERO, reads_old_vd=True, vtype_independent=False,
            validator=validate, lowerer=lower, target_mnemonic="vmacc.vv",
            operand_order=("vd", "vs1", "vs2", "vmask", "imm2", "dtype"),
            signedness=f"A={'signed' if sa else 'unsigned'},B={'signed' if sb else 'unsigned'}",
            rounding_policy="integer-modulo-2^32", semantic_inputs=inputs,
            semantic_outputs=outputs, lowering_metadata=SparseMode(sa, sb),
        )
