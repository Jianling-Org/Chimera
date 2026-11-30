# SPDX-License-Identifier: Apache-2.0
"""Scalar lowering for lane moves and vector slides."""

from riscv.extensions.rvv.backends.scalar.support import (
    _LOAD, _STORE, _emit_copy_loop, _emit_forward_loop, _integer_immediate, _load_state,
    emit_mask_skip_guard,
)
from riscv.extensions.rvv.instruction import uses_explicit_v0_mask
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.registers import normalize_gpr_name


def _address(register: str, offset: int) -> list[str]:
    return StateAccessEmitter.emit_address(register, "t6", offset).splitlines()


def _build_extract_lines(context) -> list[str]:
    rd, vs2 = context.instruction.operands
    result = normalize_gpr_name(rd)
    if result is None:
        raise ValueError(f"Expected an integer result register, got {rd}")
    addr = context.temp_register_allocator.alloc_gpr()
    return [
        *_address(addr, context.layout.get_offset(vs2)),
        f"    {_LOAD[context.state.sew // 8]:<7} {result}, 0({addr})",
    ]


def _build_move_lines(context) -> list[str]:
    vd, vs2 = context.instruction.operands
    size = context.state.sew // 8
    temps = context.temp_register_allocator
    remaining, src, dst, value = (temps.alloc_gpr() for _ in range(4))
    done = context.new_label("move_done")
    return [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}",
        *_address(src, context.layout.get_offset(vs2)),
        *_address(dst, context.layout.get_offset(vd)),
        *_emit_copy_loop(context, remaining, src, dst, value, size, pack_words=size < 8, resume_to=done),
        f"{done}:",
    ]


def _build_slide_one_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2, operand = insn.operands[:3]
    scalar = normalize_gpr_name(operand)
    if scalar is None:
        raise ValueError(f"Expected an integer register, got {operand}")
    size = context.state.sew // 8
    up = insn.opcode == "vslide1up.vx"
    masked = uses_explicit_v0_mask(insn)
    mask_offset = context.layout.get_offset("v0") if masked else None
    temps = context.temp_register_allocator
    remaining, src, dst, value = (temps.alloc_gpr() for _ in range(4))
    done = context.new_label("slide_one_done")
    resume = f"{done}_resume"
    insert = f"    {_STORE[size]:<7} {scalar}, 0({dst})"
    lines = [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}",
        *_address(dst, context.layout.get_offset(vd)),
        *_load_state(value, "vstart"), f"    bnez    {value}, {resume}",
        f"    addi    {remaining}, {remaining}, -1",
    ]
    if up:
        if masked:
            skip = f"{done}_skip_first"
            lines.extend([
                *_address(value, mask_offset), f"    ld      {value}, 0({value})",
                f"    andi    {value}, {value}, 1", f"    beqz    {value}, {skip}",
                insert, f"{skip}:",
            ])
        else:
            lines.append(insert)
        lines.extend([
            f"    beqz    {remaining}, {done}", f"    addi    {dst}, {dst}, {size}",
            *_address(src, context.layout.get_offset(vs2)),
            *_emit_copy_loop(context, remaining, src, dst, value, size,
                             mask_offset=mask_offset, mask_start=1),
        ])
    else:
        tail = f"{done}_tail"
        if masked:
            last = temps.alloc_gpr()
            lines.append(f"    mv      {last}, {remaining}")
        lines.extend([
            f"    beqz    {remaining}, {tail}", *_address(src, context.layout.get_offset(vs2) + size),
            *_emit_copy_loop(context, remaining, src, dst, value, size, mask_offset=mask_offset),
            f"{tail}:",
        ])
        if masked:
            emit_mask_skip_guard(lines, last, value, src, done)
        lines.append(insert)
    lines.extend([f"    j       {done}", f"{resume}:",
                  *_address(src, context.layout.get_offset(vs2) + (-size if up else size))])
    active = [f"    {_LOAD[size]:<7} {value}, 0({src})", f"    {_STORE[size]:<7} {value}, 0({dst})"]
    if not up:
        limit = temps.alloc_gpr()
        last = f"{resume}_last"
        copied = f"{resume}_copied"
        lines.extend([f"    addi    {limit}, {remaining}, -1", f"    slli    {limit}, {limit}, {size.bit_length() - 1}",
                      f"    add     {limit}, {dst}, {limit}"])
        active = [f"    beq     {dst}, {limit}, {last}", *active,
                  f"    j       {copied}", f"{last}:", insert, f"{copied}:"]
    lines.extend(_emit_forward_loop(context, remaining, active, ((src, size), (dst, size)),
                                    mask_offset=mask_offset, scratch=value, resume_to=done))
    lines.append(f"{done}:")
    return lines


def _build_slide_down_lines(context) -> list[str]:
    insn = context.instruction
    vd, vs2, immediate = insn.operands[:3]
    offset = _integer_immediate(immediate, unsigned=True)
    size = context.state.sew // 8
    temps = context.temp_register_allocator
    remaining, src, dst, value = (temps.alloc_gpr() for _ in range(4))
    done = context.new_label("slide_down_done")
    masked = uses_explicit_v0_mask(insn)
    mask_offset = context.layout.get_offset("v0") if masked else None
    source_offset = context.layout.get_offset(vs2)
    lines = [
        *_load_state(remaining, "vl"), f"    beqz    {remaining}, {done}",
        *_address(src, source_offset + offset * size),
        *_address(dst, context.layout.get_offset(vd)),
    ]
    if not offset:
        lines.extend(_emit_copy_loop(
            context, remaining, src, dst, value, size, mask_offset=mask_offset,
            pack_words=not masked and size < 8, resume_to=done,
        ))
    else:
        limit = temps.alloc_gpr()
        lines.extend(_address(limit, source_offset + context.state.get_vlmax() * size))
        write = f"{done}_write"
        active = [
            f"    li      {value}, 0", f"    bgeu    {src}, {limit}, {write}",
            f"    {_LOAD[size]:<7} {value}, 0({src})", f"{write}:",
            f"    {_STORE[size]:<7} {value}, 0({dst})",
        ]
        lines.extend(_emit_forward_loop(
            context, remaining, active, ((src, size), (dst, size)), mask_offset=mask_offset, scratch=value, resume_to=done,
        ))
    lines.append(f"{done}:")
    return lines
