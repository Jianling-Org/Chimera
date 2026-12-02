# SPDX-License-Identifier: Apache-2.0
"""Packed mask comparison, boolean operations, merge, and population count."""

from riscv.extensions.rvv.backends.scalar.support import (
    _LOAD, _LOAD_UNSIGNED, _STORE,
    _advance_pointers, _emit_forward_loop, _integer_immediate, _lane_addresses, _load_state, _scalar_operand,
)
from riscv.extensions.rvv.backends.scalar.handlers.half import _emit_widen_fp16, _read_fp16_scalar
from riscv.extensions.rvv.instruction import uses_explicit_v0_mask
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.registers import normalize_fpr_name, normalize_gpr_name


def _address(context, out: str, register: str) -> list[str]:
    return StateAccessEmitter.emit_address(out, "t6", context.layout.get_offset(register)).splitlines()


def _emit_vmsleu_vi(load: str, value: str, address: str, immediate: int) -> list[str]:
    if immediate == -1:
        return [f"    li      {value}, 1"]
    # Sign extension preserves the unsigned order of SEW-wide values.
    return [f"    {load:<7} {value}, {address}",
            f"    sltiu   {value}, {value}, {immediate + 1}"]


def _build_compare_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2, operand = insn.operands[:3]
    size = context.state.sew // 8
    temps = context.temp_register_allocator
    remaining, dst, result, bit, predicate, scratch = (temps.alloc_gpr() for _ in range(6))
    registers = [(vs2, size)]
    scalar_setup = []
    unsigned = insn.opcode in {"vmsgtu.vv", "vmsltu.vv"}
    if unsigned:
        registers.append((operand, size))
        rhs = temps.alloc_gpr()
    elif insn.opcode == "vmslt.vx":
        rhs, scalar_setup = _scalar_operand(context, operand, size, signed=True)
    elif insn.opcode.endswith(".vi"):
        immediate = _integer_immediate(operand)
    else:
        fp = temps.alloc_fpr()
        scalar = normalize_fpr_name(operand)
        if scalar is None:
            raise ValueError(f"Expected a floating-point register, got {operand}")
        if size == 2:
            exponent, fraction = temps.alloc_gpr(), temps.alloc_gpr()
            scalar = temps.alloc_fpr()
            scalar_setup = _read_fp16_scalar(context, predicate, scratch, operand)
            _emit_widen_fp16(scalar_setup, context.new_label, predicate, scratch, exponent, fraction)
            scalar_setup.append(f"    fmv.w.x {scalar}, {predicate}")
    setup, steps, address = _lane_addresses(context, tuple(registers))
    masked = uses_explicit_v0_mask(insn)
    if masked:
        mask_ptr, enabled = temps.alloc_gpr(), temps.alloc_gpr()
        setup.extend(_address(context, mask_ptr, "v0"))

    byte = context.new_label("compare_byte")
    lane, advance, store, done = (f"{byte}_{tag}" for tag in ("lane", "advance", "store", "done"))
    read_byte = f"{byte}_read"
    lines = [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}",
        *setup, *scalar_setup, *_address(context, dst, vd),
        *_load_state(bit, "vstart"), f"    beqz    {bit}, {byte}",
        f"    bgeu    {bit}, {remaining}, {done}", f"    sub     {remaining}, {remaining}, {bit}",
        *_advance_pointers(steps, bit, scratch),
        f"    srli    {scratch}, {bit}, 3", f"    add     {dst}, {dst}, {scratch}",
    ]
    if masked:
        lines.append(f"    add     {mask_ptr}, {mask_ptr}, {scratch}")
    lines.extend([
        f"    andi    {scratch}, {bit}, 7", f"    li      {bit}, 1",
        f"    sll     {bit}, {bit}, {scratch}", f"    j       {read_byte}",
        f"{byte}:", f"    li      {bit}, 1", f"{read_byte}:", f"    lbu     {result}, 0({dst})",
    ])
    if masked:
        lines.extend([f"    lbu     {enabled}, 0({mask_ptr})", f"    addi    {mask_ptr}, {mask_ptr}, 1"])
    lines.append(f"{lane}:")
    if masked:
        lines.extend([f"    and     {scratch}, {enabled}, {bit}", f"    beqz    {scratch}, {advance}"])
    if insn.opcode.startswith("vmf"):
        suffix, load = ("s", "flw") if size <= 4 else ("d", "fld")
        compare = f"fle.{suffix} {predicate}, {fp}, {scalar}" if insn.opcode == "vmfle.vf" else (
            f"flt.{suffix} {predicate}, {scalar}, {fp}"
        )
        if size == 2:
            lines.append(f"    lhu     {predicate}, {address(vs2, size)}")
            _emit_widen_fp16(lines, context.new_label, predicate, scratch, exponent, fraction)
            lines.append(f"    fmv.w.x {fp}, {predicate}")
        else:
            lines.append(f"    {load:<7} {fp}, {address(vs2, size)}")
        lines.append(f"    {compare}")
    elif insn.opcode == "vmsleu.vi":
        lines.extend(_emit_vmsleu_vi(_LOAD[size], predicate, address(vs2, size), immediate))
    else:
        load = (_LOAD_UNSIGNED if unsigned else _LOAD)[size]
        lines.append(f"    {load:<7} {predicate}, {address(vs2, size)}")
        if unsigned:
            lhs, rhs_order = (rhs, predicate) if insn.opcode == "vmsgtu.vv" else (predicate, rhs)
            lines.extend([f"    {load:<7} {rhs}, {address(operand, size)}",
                          f"    sltu    {predicate}, {lhs}, {rhs_order}"])
        elif insn.opcode == "vmslt.vx":
            lines.append(f"    slt     {predicate}, {predicate}, {rhs}")
        elif insn.opcode in {"vmseq.vi", "vmsne.vi"}:
            lines.extend([f"    addi    {predicate}, {predicate}, {-immediate}",
                          f"    {'seqz' if insn.opcode == 'vmseq.vi' else 'snez'}    {predicate}, {predicate}"])
        else:
            lines.extend([f"    slti    {predicate}, {predicate}, {immediate + 1}",
                          f"    xori    {predicate}, {predicate}, 1"])
    lines.extend([
        f"    neg     {predicate}, {predicate}",
        f"    xor     {predicate}, {predicate}, {result}",
        f"    and     {predicate}, {predicate}, {bit}",
        f"    xor     {result}, {result}, {predicate}",
        f"{advance}:",
        *(f"    addi    {ptr}, {ptr}, {step}" for ptr, step in steps),
        f"    addi    {remaining}, {remaining}, -1",
        f"    beqz    {remaining}, {store}",
        f"    slli    {bit}, {bit}, 1",
        f"    andi    {scratch}, {bit}, 255",
        f"    bnez    {scratch}, {lane}",
        f"{store}:",
        f"    sb      {result}, 0({dst})",
        f"    addi    {dst}, {dst}, 1",
        f"    bnez    {remaining}, {byte}",
        f"{done}:",
    ])
    return lines


def _build_mask_logic_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2 = insn.operands[:2]
    copy = insn.opcode == "vmmv.m"
    vs1 = vs2 if copy else insn.operands[2]
    temps = context.temp_register_allocator
    remaining, value, rhs, bits, start = (temps.alloc_gpr() for _ in range(5))
    setup, steps, address = _lane_addresses(context, ((vd, 8), (vs2, 8), (vs1, 8)))
    pointer = steps[0][0]
    loop = context.new_label("mask_word")
    tail, done = f"{loop}_tail", f"{loop}_done"
    aligned, head = f"{loop}_aligned", f"{loop}_head"
    compute = [f"    ld      {value}, {address(vs2, 8)}"]
    if not copy:
        compute.append(f"    ld      {rhs}, {address(vs1, 8)}")
        if insn.opcode == "vmandn.mm":
            compute.append(f"    not     {rhs}, {rhs}")
        compute.append(f"    and     {value}, {value}, {rhs}")
    merge = [
        f"    ld      {rhs}, {address(vd, 8)}", f"    xor     {value}, {value}, {rhs}",
        f"    and     {value}, {value}, {bits}", f"    xor     {value}, {value}, {rhs}",
        f"    sd      {value}, {address(vd, 8)}",
    ]
    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        *_load_state(start, "vstart"), f"    beqz    {start}, {aligned}",
        f"    bgeu    {start}, {remaining}, {done}",
        f"    srli    {value}, {start}, 6", f"    slli    {rhs}, {value}, 3",
        f"    add     {pointer}, {pointer}, {rhs}", f"    slli    {value}, {value}, 6",
        f"    sub     {remaining}, {remaining}, {value}",
        f"    li      {bits}, -1", f"    sll     {bits}, {bits}, {start}",
        f"    li      {value}, 64", f"    bgeu    {remaining}, {value}, {head}",
        f"    li      {value}, 1", f"    sll     {value}, {value}, {remaining}",
        f"    addi    {value}, {value}, -1", f"    and     {bits}, {bits}, {value}",
        f"{head}:", *compute, *merge,
        f"    addi    {pointer}, {pointer}, 8", f"    addi    {remaining}, {remaining}, -64",
        f"    blez    {remaining}, {done}", f"{aligned}:",
        f"    addi    {remaining}, {remaining}, -64",
        f"    bltz    {remaining}, {tail}",
        f"{loop}:", *compute,
        f"    sd      {value}, {address(vd, 8)}",
        f"    addi    {pointer}, {pointer}, 8",
        f"    addi    {remaining}, {remaining}, -64",
        f"    bgez    {remaining}, {loop}",
        f"{tail}:",
        f"    andi    {remaining}, {remaining}, 63",
        f"    beqz    {remaining}, {done}", *compute,
        f"    li      {bits}, 1",
        f"    sll     {bits}, {bits}, {remaining}",
        f"    addi    {bits}, {bits}, -1",
        *merge, f"{done}:",
    ]


def _build_merge_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2, operand, _ = insn.operands
    size = context.state.sew // 8
    vector = insn.opcode == "vmerge.vvm"
    temps = context.temp_register_allocator
    remaining, value = temps.alloc_gpr(), temps.alloc_gpr()
    registers = ((vd, size), (vs2, size)) + (((operand, size),) if vector else ())
    setup, steps, address = _lane_addresses(context, registers)
    done = context.new_label("merge_done")
    dst = address(vd, size)
    if vector:
        active = [f"    {_LOAD[size]:<7} {value}, {address(operand, size)}"]
        scalar = value
    else:
        scalar, active = _scalar_operand(context, operand, 8, signed=True)
    active.append(f"    {_STORE[size]:<7} {scalar}, {dst}")
    inactive = [f"    {_LOAD[size]:<7} {value}, {address(vs2, size)}", f"    {_STORE[size]:<7} {value}, {dst}"]
    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}", *setup,
        *_emit_forward_loop(context, remaining, active, steps, mask_offset=context.layout.get_offset("v0"),
                            scratch=value, inactive=inactive, resume_to=done),
        f"{done}:",
    ]


def _build_popcount_lines(context) -> list[str]:
    insn = context.instruction
    rd = normalize_gpr_name(insn.operands[0])
    if rd is None:
        raise ValueError(f"Expected an integer result register, got {insn.operands[0]}")
    temps = context.temp_register_allocator
    remaining, src, word, scratch, total = (temps.alloc_gpr() for _ in range(5))
    pairs, nibbles, bytes_, sum_bytes = (temps.alloc_gpr() for _ in range(4))
    masked = uses_explicit_v0_mask(insn)
    loop = context.new_label("popcount_word")
    count, done = f"{loop}_count", f"{loop}_done"
    lines = [
        *_load_state(remaining, "vl"), f"    li      {total}, 0",
        f"    beqz    {remaining}, {done}", *_address(context, src, insn.operands[1]),
        f"    li      {pairs}, 0x5555555555555555", f"    li      {nibbles}, 0x3333333333333333",
        f"    li      {bytes_}, 0x0f0f0f0f0f0f0f0f", f"    li      {sum_bytes}, 0x0101010101010101",
    ]
    if masked:
        mask_ptr = temps.alloc_gpr()
        lines.extend(_address(context, mask_ptr, "v0"))
    lines.extend([f"{loop}:", f"    ld      {word}, 0({src})"])
    if masked:
        lines.extend([f"    ld      {scratch}, 0({mask_ptr})", f"    and     {word}, {word}, {scratch}",
                      f"    addi    {mask_ptr}, {mask_ptr}, 8"])
    lines.extend([
        f"    li      {scratch}, 64",
        f"    bgeu    {remaining}, {scratch}, {count}",
        f"    sub     {scratch}, {scratch}, {remaining}",
        f"    sll     {word}, {word}, {scratch}",
        f"    li      {remaining}, 64",
        f"{count}:",
        f"    srli    {scratch}, {word}, 1", f"    and     {scratch}, {scratch}, {pairs}",
        f"    sub     {word}, {word}, {scratch}",
        f"    srli    {scratch}, {word}, 2", f"    and     {scratch}, {scratch}, {nibbles}",
        f"    and     {word}, {word}, {nibbles}", f"    add     {word}, {word}, {scratch}",
        f"    srli    {scratch}, {word}, 4", f"    add     {word}, {word}, {scratch}",
        f"    and     {word}, {word}, {bytes_}", f"    mul     {word}, {word}, {sum_bytes}",
        f"    srli    {word}, {word}, 56", f"    add     {total}, {total}, {word}",
        f"    addi    {src}, {src}, 8", f"    addi    {remaining}, {remaining}, -64",
        f"    bnez    {remaining}, {loop}", f"{done}:", f"    mv      {rd}, {total}",
    ])
    return lines
