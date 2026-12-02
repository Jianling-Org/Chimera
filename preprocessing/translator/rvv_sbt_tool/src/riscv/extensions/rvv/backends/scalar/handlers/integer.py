# SPDX-License-Identifier: Apache-2.0
"""Integer lane, widening, fixed-point, and reduction lowering."""

from riscv.extensions.rvv.backends.scalar.support import (
    _LOAD, _LOAD_UNSIGNED, _STORE,
    _emit_forward_loop, _emit_lane_loop, _integer_immediate, _lane_addresses,
    _load_state, _scalar_operand, _vector_group_bounds,
)
from riscv.extensions.rvv.instruction import uses_explicit_v0_mask
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.extensions.rvv.runtime.layout import CSR_OFFSETS
from riscv.registers import normalize_gpr_name


_BINARY = {"vsub": "sub", "vmul": "mul", "vand": "and", "vrem": "rem"}


def _build_elementwise_lines(context) -> list[str]:
    insn = context.instruction
    operation, form = insn.opcode.split(".")
    vd, vs2 = insn.operands[:2]
    size = context.state.sew // 8
    temps = context.temp_register_allocator
    remaining, lhs = temps.alloc_gpr(), temps.alloc_gpr()
    registers = [(vd, size), (vs2, size)]
    scalar_setup = []
    if form == "vv":
        vs1 = insn.operands[2]
        registers.append((vs1, size))
        rhs = temps.alloc_gpr()
    elif form == "vx":
        rhs, scalar_setup = _scalar_operand(context, insn.operands[2], size, signed=True)
    elif operation == "vrsub":
        immediate = _integer_immediate(insn.operands[2])
        rhs = "zero"
        if immediate:
            rhs = temps.alloc_gpr()
            scalar_setup = [f"    li      {rhs}, {immediate}"]
    elif form == "vi":
        shift = _integer_immediate(insn.operands[2], unsigned=True) & (size * 8 - 1)
    setup, steps, address = _lane_addresses(context, tuple(registers))
    done = context.new_label("integer_done")

    def emit_lane(lane: int) -> list[str]:
        active = [f"    {_LOAD[size]:<7} {lhs}, {address(vs2, size, lane)}"]
        if form == "vv":
            active.append(f"    {_LOAD[size]:<7} {rhs}, {address(vs1, size, lane)}")
        if operation in _BINARY:
            active.append(f"    {_BINARY[operation]:<7} {lhs}, {lhs}, {rhs}")
        elif operation == "vrsub":
            active.append(f"    sub     {lhs}, {rhs}, {lhs}")
        elif operation == "vneg":
            active.append(f"    neg     {lhs}, {lhs}")
        elif operation == "vsra":
            active.append(f"    srai    {lhs}, {lhs}, {shift}")
        else:
            keep = context.new_label("integer_keep")
            branch = "bge" if operation == "vmax" else "ble"
            active.extend([f"    {branch:<7} {lhs}, {rhs}, {keep}", f"    mv      {lhs}, {rhs}", f"{keep}:"])
        active.append(f"    {_STORE[size]:<7} {lhs}, {address(vd, size, lane)}")
        return active

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup, *scalar_setup,
        *_emit_lane_loop(context, remaining, steps, emit_lane, scratch=lhs, resume_to=done), f"{done}:",
    ]


_WIDENING = {
    "vwadd": "add", "vwaddu": "add", "vwsub": "sub", "vwsubu": "sub",
    "vwmul": "mul", "vwmulu": "mul",
    "vwmacc": "mul", "vwmaccu": "mul", "vwmaccsu": "mul",
}


def _build_wide_lines(context) -> list[str]:
    insn = context.instruction
    operation, form = insn.opcode.split(".", 1)
    size = context.state.sew // 8
    accumulating = operation.startswith("vwmacc")
    converting = operation in {"vwcvtu", "vzext"}
    vd = insn.operands[0]
    vs2 = insn.operands[2 if accumulating else 1]
    narrow = size // 4 if operation == "vzext" else size
    wide = size if operation == "vzext" else size * 2
    lhs_size = wide if form == "wv" else narrow
    unsigned = operation.endswith("u") or converting
    loads = _LOAD_UNSIGNED if unsigned else _LOAD
    temps = context.temp_register_allocator
    remaining, lhs = temps.alloc_gpr(), temps.alloc_gpr()
    registers = [(vd, wide), (vs2, lhs_size)]
    scalar_setup = []
    if form in {"vv", "wv"}:
        vs1 = insn.operands[2]
        registers.append((vs1, narrow))
        rhs = temps.alloc_gpr()
    elif form == "vx":
        rhs, scalar_setup = _scalar_operand(
            context, insn.operands[1 if accumulating else 2], narrow,
            signed=operation == "vwmaccsu" or not unsigned,
        )
    if accumulating:
        # The old vd is read at twice the multiplicand EEW, so the two
        # source groups must be physically disjoint.
        dst_start, dst_end = _vector_group_bounds(context, vd, wide * 8)
        src_start, src_end = _vector_group_bounds(context, vs2, narrow * 8)
        if max(dst_start, src_start) < min(dst_end, src_end):
            raise ValueError(f"Widening multiply-accumulate has overlapping source groups: {vd}, {vs2}")
        acc = temps.alloc_gpr()
    setup, steps, address = _lane_addresses(context, tuple(registers))
    done = context.new_label("widening_done")

    def emit_lane(lane: int) -> list[str]:
        active = [f"    {loads[lhs_size]:<7} {lhs}, {address(vs2, lhs_size, lane)}"]
        if form in {"vv", "wv"}:
            active.append(f"    {loads[narrow]:<7} {rhs}, {address(vs1, narrow, lane)}")
        if not converting:
            active.append(f"    {_WIDENING[operation]:<7} {lhs}, {lhs}, {rhs}")
        if accumulating:
            active.extend([
                f"    {_LOAD[wide]:<7} {acc}, {address(vd, wide, lane)}",
                f"    add     {lhs}, {lhs}, {acc}",
            ])
        active.append(f"    {_STORE[wide]:<7} {lhs}, {address(vd, wide, lane)}")
        return active

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup, *scalar_setup,
        *_emit_lane_loop(context, remaining, steps, emit_lane, scratch=lhs, resume_to=done), f"{done}:",
    ]


def _round(context, value: str, discarded: str, scratch: str, mode: str) -> list[str]:
    """Apply vxrm. The most significant discarded bit is at bit 63."""
    nearest = context.new_label("round_nearest")
    even, add, odd, done = (f"{nearest}_{tag}" for tag in ("even", "add", "odd", "done"))
    return [
        f"    beqz    {mode}, {nearest}",
        f"    li      {scratch}, 1",
        f"    beq     {mode}, {scratch}, {even}",
        f"    andi    {scratch}, {mode}, 1",
        f"    bnez    {scratch}, {odd}",
        f"    j       {done}",
        f"{even}:",
        f"    bgez    {discarded}, {done}",
        f"    slli    {discarded}, {discarded}, 1",
        f"    sltu    {discarded}, zero, {discarded}",
        f"    or      {discarded}, {discarded}, {value}",
        f"    andi    {discarded}, {discarded}, 1",
        f"    j       {add}",
        f"{nearest}:",
        f"    srli    {discarded}, {discarded}, 63",
        f"{add}:",
        f"    add     {value}, {value}, {discarded}",
        f"    j       {done}",
        f"{odd}:",
        f"    sltu    {discarded}, zero, {discarded}",
        f"    or      {value}, {value}, {discarded}",
        f"{done}:",
    ]


def _clip(context, value: str, limit: str, saturated: str, size: int, *, signed: bool) -> list[str]:
    clamp = context.new_label("clip")
    done = f"{clamp}_done"
    high = (1 << (size * 8 - int(signed))) - 1
    lines = [
        f"    li      {limit}, {high}",
        f"    {'blt' if signed else 'bltu':<7} {limit}, {value}, {clamp}",
    ]
    if signed:
        lines.extend([f"    li      {limit}, {-high - 1}", f"    blt     {value}, {limit}, {clamp}"])
    lines.extend([f"    j       {done}", f"{clamp}:", f"    mv      {value}, {limit}",
                  f"    li      {saturated}, 1", f"{done}:"])
    return lines


def _build_fixed_point_lines(context) -> list[str]:
    insn = context.instruction
    operation, form = insn.opcode.split(".")
    vd, vs2, operand = insn.operands[:3]
    size = context.state.sew // 8
    source_size = 2 * size if form.startswith("w") else size
    unsigned = operation.endswith("u") or operation == "vnsrl"
    saturated_operation = operation in {"vnclip", "vnclipu", "vsaddu", "vssubu"}
    average = operation == "vaaddu"
    temps = context.temp_register_allocator
    remaining, value, scratch = (temps.alloc_gpr() for _ in range(3))
    registers = [(vd, size), (vs2, source_size)]
    prelude = []
    shift = None
    if average:
        rhs = temps.alloc_gpr()
        registers.append((operand, size))
    elif form == "vx":
        rhs, prelude = _scalar_operand(context, operand, size, signed=False)
    elif form == "wx":
        register = normalize_gpr_name(operand)
        if register is None:
            raise ValueError(f"Expected a shift register, got {operand}")
        shift = temps.alloc_gpr()
        prelude = [f"    andi    {shift}, {register}, {source_size * 8 - 1}"]
    else:
        shift = _integer_immediate(operand, unsigned=True) & (source_size * 8 - 1)
    rounds = average or (
        operation in {"vnclip", "vnclipu", "vssra"} and shift != 0
    )
    if rounds:
        mode, discarded = temps.alloc_gpr(), temps.alloc_gpr()
        prelude.extend([*_load_state(mode, "vcsr"), f"    srli    {mode}, {mode}, 1",
                        f"    andi    {mode}, {mode}, 3"])
    if saturated_operation:
        saturated = temps.alloc_gpr()
        prelude.append(f"    li      {saturated}, 0")
    setup, steps, address = _lane_addresses(context, tuple(registers))
    done = context.new_label("fixed_point_done")
    load = (_LOAD_UNSIGNED if unsigned else _LOAD)[source_size]
    active = [f"    {load:<7} {value}, {address(vs2, source_size)}"]

    if average:
        active.extend([
            f"    {_LOAD_UNSIGNED[size]:<7} {rhs}, {address(operand, size)}",
            f"    xor     {discarded}, {value}, {rhs}",
            f"    slli    {discarded}, {discarded}, 63",
            f"    add     {scratch}, {value}, {rhs}",
        ])
        if size == 8:
            # Preserve the carry of the 65-bit sum before shifting.
            active.extend([
                f"    sltu    {value}, {scratch}, {value}",
                f"    slli    {value}, {value}, 63",
                f"    srli    {scratch}, {scratch}, 1",
                f"    or      {value}, {value}, {scratch}",
            ])
        else:
            active.append(f"    srli    {value}, {scratch}, 1")
        active.extend(_round(context, value, discarded, scratch, mode))
    elif operation in {"vsaddu", "vssubu"}:
        fit = context.new_label("saturating_fit")
        if operation == "vssubu":
            active.extend([
                f"    sltu    {scratch}, {value}, {rhs}",
                f"    sub     {value}, {value}, {rhs}",
                f"    beqz    {scratch}, {fit}",
                f"    li      {value}, 0",
                f"    li      {saturated}, 1",
                f"{fit}:",
            ])
        else:
            active.append(f"    add     {value}, {value}, {rhs}")
            if size == 8:
                active.extend([
                    f"    bgeu    {value}, {rhs}, {fit}",
                    f"    li      {value}, -1",
                    f"    li      {saturated}, 1",
                    f"{fit}:",
                ])
            else:
                active.extend(_clip(context, value, scratch, saturated, size, signed=False))
    else:
        dynamic = isinstance(shift, str)
        after_round = context.new_label("shift_zero") if dynamic and rounds else None
        if after_round:
            active.append(f"    beqz    {shift}, {after_round}")
        if rounds:
            if dynamic:
                active.extend([
                    f"    neg     {discarded}, {shift}",
                    f"    sll     {discarded}, {value}, {discarded}",
                ])
            else:
                active.append(f"    slli    {discarded}, {value}, {64 - shift}")
        if shift:
            mnemonic = ("srl" if unsigned else "sra") + ("" if dynamic else "i")
            active.append(f"    {mnemonic:<7} {value}, {value}, {shift}")
        if rounds:
            active.extend(_round(context, value, discarded, scratch, mode))
        if after_round:
            active.append(f"{after_round}:")
        if saturated_operation:
            active.extend(_clip(context, value, scratch, saturated, size, signed=not unsigned))
    active.append(f"    {_STORE[size]:<7} {value}, {address(vd, size)}")
    masked = uses_explicit_v0_mask(insn)
    lines = [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup, *prelude,
        *_emit_forward_loop(context, remaining, active, steps,
                            mask_offset=context.layout.get_offset("v0") if masked else None,
                            scratch=value, resume_to=done),
    ]
    if saturated_operation:
        lines.extend([
            f"    beqz    {saturated}, {done}",
            *StateAccessEmitter.emit_address(scratch, "t6", CSR_OFFSETS["vcsr"]).splitlines(),
            f"    ld      {value}, 0({scratch})",
            f"    ori     {value}, {value}, 1",
            f"    sd      {value}, 0({scratch})",
            f"    sd      {saturated}, {CSR_OFFSETS['vxsat'] - CSR_OFFSETS['vcsr']}({scratch})",
        ])
    lines.append(f"{done}:")
    return lines


def _build_reduction_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2, vs1 = insn.operands[:3]
    size = context.state.sew // 8
    result_size = size * 2 if insn.opcode == "vwredsum.vs" else size
    temps = context.temp_register_allocator
    remaining, pointer, acc, value = (temps.alloc_gpr() for _ in range(4))
    layout = context.layout
    done = context.new_label("integer_reduction_done")

    def emit_lane(lane: int) -> list[str]:
        return [
            f"    {_LOAD[size]:<7} {value}, {lane * size}({pointer})",
            f"    add     {acc}, {acc}, {value}",
        ]

    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}",
        *StateAccessEmitter.emit_address(pointer, "t6", layout.get_offset(vs1)).splitlines(),
        f"    {_LOAD[result_size]:<7} {acc}, 0({pointer})",
        *StateAccessEmitter.emit_address(pointer, "t6", layout.get_offset(vs2)).splitlines(),
        *_emit_lane_loop(context, remaining, ((pointer, size),), emit_lane, scratch=value),
        *StateAccessEmitter.emit_address(pointer, "t6", layout.get_offset(vd)).splitlines(),
        f"    {_STORE[result_size]:<7} {acc}, 0({pointer})", f"{done}:",
    ]
