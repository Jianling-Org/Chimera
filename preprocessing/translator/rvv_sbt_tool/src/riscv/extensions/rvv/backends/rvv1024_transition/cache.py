# SPDX-License-Identifier: Apache-2.0
"""Write-through RVV256 state in private RVV1024 registers.

Source v0-v27 occupy paired slots in v16-v29, except v3/v5/v7 in v1/v2/v3.
Source v28-v31 occupy v12-v15 individually. Single slots use the low 32 bytes;
the displaced paired slots are unused. v7 holds committed source VL in its
low 64 bits. Canonical source state remains current at every exit.
"""

from riscv.extensions.rvv.backends.rvv1024_transition import state_view
from riscv.extensions.rvv.runtime.access import STATE_BASE_MARKER
from riscv.extensions.rvv.translation.temps import (
    TempRegisterAllocator, current_vector_clobbers, record_vreg_group,
)
from riscv.extensions.rvv.backends.rvv1024_transition.lowering_metadata import lowering_metadata
from riscv.extensions.rvv.backends.rvv1024_transition.operands import _parse_simm5


CACHE_FIRST = 16
CACHE_REGISTERS = 16
SINGLE_REGISTERS = {3: "v1", 5: "v2", 7: "v3",
                    28: "v12", 29: "v13", 30: "v14", 31: "v15"}
TYPED_LMUL = {8: "mf8", 16: "mf4", 32: "mf2", 64: "m1"}


def set_typed_vl(lines, value, sew):
    lines.append(f"    vsetvli zero, {value}, e{sew}, {TYPED_LMUL[sew]}, tu, mu")


def restore_typed_vl(lines, value, address):
    """Derive private SEW from committed vtype; linear tracker state may be stale."""
    state_view.emit_load_csr(lines, value, address, "vtype")
    lines.extend((f"    andi {value}, {value}, 24",
                  f"    srli {address}, {value}, 3",
                  f"    addi {address}, {address}, 5",
                  f"    andi {address}, {address}, 7",
                  f"    or {address}, {address}, {value}",
                  "    vsetivli zero, 1, e64, m1, tu, mu",
                  f"    vmv.x.s {value}, v7",
                  f"    vsetvl zero, {value}, {address}"))


def initialize(lines, value, address):
    # Expand backwards so the paired destination cannot overwrite an unread
    # packed input. v30/v31 are temporary staging for the four single registers.
    record_vreg_group(f"v{CACHE_FIRST}", CACHE_REGISTERS)
    record_vreg_group("v12", 4)
    record_vreg_group("v1", 3)
    state_view.emit_load_csr(lines, value, address, "vl")
    update_vl(lines, value)
    lines.extend((f"    vl8re8.v v16, (t6)  # {STATE_BASE_MARKER}",
                  f"    li {value}, 64", f"    vsetvli zero, {value}, e8, m1, ta, ma"))
    for group in range(7, -1, -1):
        source = 16 + group
        even, odd = 16 + 2*group, 17 + 2*group
        if even != source:
            lines.append(f"    vmv1r.v v{even}, v{source}")
        lines.append(f"    vslidedown.vx v{odd}, v{source}, {value}")
    lines.append("    vsetivli zero, 16, e16, m1, ta, ma")
    for source in (3, 5, 7):
        lines.append(f"    vslidedown.vi {SINGLE_REGISTERS[source]}, v{16 + source//2}, 16")
    for index in range(4):
        original = 30 + index//2
        if index % 2:
            lines.append(f"    vslidedown.vi v{12+index}, v{original}, 16")
        else:
            lines.append(f"    vmv.v.v v{12+index}, v{original}")
    restore_typed_vl(lines, value, address)


def _bank(register, sew):
    index = int(register[1:])
    if index in SINGLE_REGISTERS:
        return SINGLE_REGISTERS[index], 0
    return f"v{CACHE_FIRST + index // 2}", (index % 2) * state_view.SOURCE_VLENB // (sew // 8)


def _extract(lines, temporary, source, sew, scratch):
    register, offset = _bank(source, sew)
    if offset == 0:
        lines.append(f"    vmv.v.v {temporary}, {register}")
    elif offset <= 31:
        lines.append(f"    vslidedown.vi {temporary}, {register}, {offset}")
    else:
        lines.extend((f"    li {scratch}, {offset}", f"    vslidedown.vx {temporary}, {register}, {scratch}"))


def _source_operand(lines, temporary, source, sew, scratch, *, avoid=None):
    register, offset = _bank(source, sew)
    if offset == 0 and register != avoid:
        return register
    record_vreg_group(temporary, 1)
    _extract(lines, temporary, source, sew, scratch)
    return temporary


def _split_group(register):
    first = int(register[1:])
    return first in SINGLE_REGISTERS or first + 1 in SINGLE_REGISTERS


def _commit(lines, temporary, destination, sew, vl, scratch, fixed_vl=None):
    # Commit active elements now; tu preserves the other source registers in this bank.
    register, offset = _bank(destination, sew)
    address = "t6" if vl == scratch else scratch
    state_view.emit_source_vreg_address(lines, address, destination)
    lines.append(f"    vse{sew}.v {temporary}, ({address})  # {STATE_BASE_MARKER}")
    if temporary == register and not offset:
        return
    if fixed_vl is not None:
        lines.append(f"    li {vl}, {fixed_vl + offset}")
    elif offset:
        lines.append(f"    addi {vl}, {vl}, {offset}")
    lines.append(f"    vsetvli zero, {vl}, e{sew}, m1, tu, mu")
    record_vreg_group(register, 1)
    if offset <= 31:
        lines.append(f"    vslideup.vi {register}, {temporary}, {offset}")
    else:
        lines.extend((f"    li {scratch}, {offset}", f"    vslideup.vx {register}, {temporary}, {scratch}"))


def emit_cached(context, plan):
    """Lower validated small source groups without round-tripping their inputs."""
    insn, state = context.instruction, context.state
    op = insn.opcode
    operands = list(plan.normalized_operands)
    masked = bool(operands and operands[-1] == "v0.t")
    whole = op in {"vmv1r.v", "vmv2r.v"}
    mask_compare = (op == "vmseq.vi" and not masked
                    and (state.sew, state.lmul) == (8, 0.5)
                    and int(operands[0][1:]) < 28
                    and int(operands[0][1:]) % 2 == 0)
    widening = op in {"vwmacc.vv", "vfwcvt.f.f.v"} and (state.sew, state.lmul) == (16, 1)
    floating = (state.sew, state.lmul) == (32, 2) and op in {"vfmul.vf", "vfmacc.vv", "vfcvt.f.x.v", "vmv.v.i"}
    supported = whole or mask_compare or (not masked and (
        widening or floating
        or ((state.sew, state.lmul) == (16, 1) and op in {"vmacc.vx", "vzext.vf2", "vsub.vx", "vle16.v", "vmv.v.i"})
        or ((state.sew, state.lmul) == (8, 0.5) and op in {"vand.vi", "vsrl.vx", "vsll.vi", "vsrl.vi", "vor.vv"})
        or (op == "vle8.v" and (state.sew, state.lmul) in {(8, 0.5), (16, 1)})
    )) or (op == "vadd.vi" and (state.sew, state.lmul) == (16, 1) and masked)
    if whole and op == "vmv2r.v" and any(_split_group(token) for token in operands[:2]):
        return None
    if widening and _split_group(operands[0]):
        return None
    if floating and any(token.startswith("v") and token[1:].isdigit() and _split_group(token) for token in operands):
        return None
    if not supported:
        return None
    temps = TempRegisterAllocator(insn, reserved_gprs=("t6",))
    read_groups = []
    if plan.spec.reads_old_vd or masked:
        read_groups.append((operands[0], 32 if widening else state.sew))
    for operand in operands[1:]:
        if operand.startswith("v") and operand[1:].isdigit():
            read_groups.append((operand, 16 if mask_compare else state.sew))
    # Preserve VL in a GPR when extraction needs large slide offsets. Re-reading
    # it from a vector or CSR was slower than keeping the second saved GPR.
    single = whole or all(_bank(reg, sew)[1] <= 31 for reg, sew in read_groups)
    destination = operands[0]
    result, source, source2 = "v8", "v10", "v11"
    direct = int(destination[1:]) in SINGLE_REGISTERS or (
        not whole and not widening and not floating and not mask_compare
        and _bank(destination, 8)[1] == 0
    )
    if direct:
        result = _bank(destination, 8)[0]
    narrow_group = (not (whole or widening or floating or mask_compare)
                    and direct and all(_bank(reg, width)[1] == 0 for reg, width in read_groups))
    if narrow_group:
        # The entry invariant supplies the exact VL for these source shapes.
        # A direct commit uses only t6 and never needs a scalar merge length.
        vl = scratch = "zero"
    else:
        vl = temps.alloc_gpr()
        scratch = vl if single else temps.alloc_gpr()
    record_vreg_group(result, 2 if widening else 1)
    lines = [f"    # Write-through cached {op}: {insn.op_str}"]
    if whole:
        saved_type = temps.alloc_gpr()
        lines.append(f"    csrr {saved_type}, vtype")
        count = state_view.source_group_byte_size(1 if op == "vmv1r.v" else 2)
        lines.extend((f"    li {vl}, {count}", f"    vsetvli zero, {vl}, e8, m1, ta, ma"))
        _extract(lines, result, operands[1], 8, scratch)
        _commit(lines, result, destination, 8, vl, scratch, fixed_vl=count)
        # Whole moves ignore source vtype and can follow VL>=128. An e8
        # vmv.x.s would truncate or sign-extend that cached source length.
        lines.extend(("    vsetivli zero, 1, e64, m1, tu, mu",
                      f"    vmv.x.s {vl}, v7",
                      f"    vsetvl zero, {vl}, {saved_type}"))
        return lines
    # All selected data shapes have source VLMAX <= 16, so sign extension at
    # any valid target SEW preserves VL. Internal ready edges have vstart=0.
    if not narrow_group:
        lines.append(f"    vmv.x.s {vl}, v7")
    if mask_compare:
        bank, _ = _bank(destination, 8)
        record_vreg_group(bank, 1)
        # Preserve the full source mask, including VL=0 and undisturbed tail.
        lines.append(f"    vmv1r.v {result}, {bank}")
        if _bank(operands[1], 16)[1]:
            # Mask tails may be computed up to VLMAX, so seed all 16 input bytes.
            lines.append("    vsetivli zero, 8, e16, m1, ta, ma")
        source = _source_operand(lines, source, operands[1], 16, scratch)
        if _bank(operands[1], 16)[1]:
            set_typed_vl(lines, vl, 8)
        lines.extend((f"    vmseq.vi {result}, {source}, {_parse_simm5(operands[2])}",
                      "    vsetivli zero, 16, e16, mf4, tu, mu"))
        state_view.emit_source_vreg_address(lines, "t6", destination)
        lines.extend((f"    vse16.v {result}, (t6)  # {STATE_BASE_MARKER}",
                      f"    vslideup.vi {bank}, {result}, 0"))
        set_typed_vl(lines, vl, 8)
        return lines
    if widening:
        if op == "vwmacc.vv":
            lines.append(f"    vsetvli zero, {vl}, e32, m1, ta, ma")
            _extract(lines, result, destination, 32, scratch)
        lines.append(f"    vsetvli zero, {vl}, e16, m1, ta, ma")
        record_vreg_group(source, 1)
        source = _source_operand(lines, source, operands[1], 16, scratch)
        if op == "vwmacc.vv":
            record_vreg_group(source2, 1)
            source2 = _source_operand(lines, source2, operands[2], 16, scratch)
            lines.append(f"    {op} {result}, {source}, {source2}")
        else:
            lines.append(f"    {op} {result}, {source}")
        lines.append(f"    vsetvli zero, {vl}, e32, m1, ta, ma")
        _commit(lines, result, destination, 32, vl, scratch)
        set_typed_vl(lines, vl, state.sew)
        return lines
    sew = 32 if floating else 8 if op == "vle8.v" else state.sew
    policy = "tu, mu" if masked or direct else "ta, ma"
    if not narrow_group:
        lines.append(f"    vsetvli zero, {vl}, e{sew}, m1, {policy}")
    if op in {"vmacc.vx", "vfmacc.vv"}:
        if not direct:
            _extract(lines, result, destination, sew, scratch)
        record_vreg_group(source, 1)
        source = _source_operand(lines, source, operands[2] if op == "vmacc.vx" else operands[1], sew, scratch)
        if op == "vmacc.vx":
            lines.append(f"    vmacc.vx {result}, {operands[1]}, {source}")
        else:
            record_vreg_group(source2, 1)
            source2 = _source_operand(lines, source2, operands[2], sew, scratch)
            lines.append(f"    vfmacc.vv {result}, {source}, {source2}")
    elif op in {"vand.vi", "vsrl.vx", "vsll.vi", "vsrl.vi", "vsub.vx", "vfmul.vf"}:
        record_vreg_group(source, 1)
        source = _source_operand(lines, source, operands[1], sew, scratch)
        lines.append(f"    {op} {result}, {source}, {operands[2]}")
    elif op == "vor.vv":
        record_vreg_group(source, 1)
        record_vreg_group(source2, 1)
        source = _source_operand(lines, source, operands[1], sew, scratch)
        source2 = _source_operand(lines, source2, operands[2], sew, scratch)
        lines.append(f"    vor.vv {result}, {source}, {source2}")
    elif op == "vmv.v.i":
        lines.append(f"    vmv.v.i {result}, {operands[1]}")
    elif op == "vfcvt.f.x.v":
        record_vreg_group(source, 1)
        source = _source_operand(lines, source, operands[1], sew, scratch)
        lines.append(f"    vfcvt.f.x.v {result}, {source}")
    elif op == "vadd.vi":
        record_vreg_group("v0", 1)
        lines.append(f"    vmv1r.v v0, v{CACHE_FIRST}")
        if not direct:
            _extract(lines, result, destination, 16, scratch)
        if operands[1] == destination:
            source = result
        else:
            record_vreg_group(source, 1)
            source = _source_operand(lines, source, operands[1], 16, scratch)
        lines.append(f"    vadd.vi {result}, {source}, {operands[2]}, v0.t")
    elif op == "vzext.vf2":
        record_vreg_group(source, 1)
        source = _source_operand(lines, source, operands[1], 16, scratch, avoid=result)
        sew = 16
        lines.append(f"    vzext.vf2 {result}, {source}")
    else:
        lines.append(f"    {op} {result}, {operands[1]}")
    _commit(lines, result, destination, sew, vl, scratch)
    if not narrow_group:
        if _bank(destination, sew)[1]:
            lines.append(f"    vmv.x.s {vl}, v7")
        set_typed_vl(lines, vl, state.sew)
    return lines


def refresh(lines, context, plan, value, scratch):
    """Repair source destinations and every private cache register used as scratch."""
    kind = lowering_metadata(plan.spec).validation_kind
    if "vreg" not in plan.spec.state_writes:
        width = 0
    elif kind in {"mask-compare", "mask-single", "mask-all", "reduction", "float-reduction",
                  "float-reduction-widen", "integer-reduction-widen"}:
        width = 1
    elif kind in {"integer-widen", "integer-widen-immediate", "integer-wide-narrow",
                  "float-widen", "float-convert-widen"}:
        width = max(1, int(context.state.lmul * 2))
    elif kind in {"move-simm5", "integer-same-width", "float-same-width",
                  "narrow", "narrow-immediate", "extend-2", "extend-4", "extend-8",
                  "gather", "gather-e16-index", "slide", "slide-immediate", "slide-non-overlap", "mask-merge"}:
        width = max(1, int(context.state.lmul))
    else:
        initialize(lines, value, scratch)
        return
    registers = {reg for reg in current_vector_clobbers()
                 if 12 <= int(reg[1:]) < 30 or reg in {"v1", "v2", "v3"}}
    if width:
        first = int(plan.normalized_operands[0][1:])
        registers.update(_bank(f"v{reg}", 8)[0] for reg in range(first, first+width))
    state_view.emit_load_csr(lines, value, scratch, "vl")
    update_vl(lines, value)
    for register in sorted(registers, key=lambda reg: int(reg[1:])):
        number = int(register[1:])
        source = 2*number+1 if number < 4 else number + 16 if number < 16 else 2*(number-16)
        record_vreg_group(register, 1)
        state_view.emit_source_vreg_address(lines, scratch, f"v{source}")
        # Only the first 32/64 bytes are cache data. The 128-byte load remains
        # inside the existing 0x1040-byte state allocation, including v31.
        lines.append(f"    vl1re8.v {register}, ({scratch})")
    restore_typed_vl(lines, value, scratch)


def update_vl(lines, value):
    """Keep all 64 VL bits defined before a later read at a smaller target SEW."""
    record_vreg_group("v7", 1)
    lines.extend(("    vsetivli zero, 1, e64, m1, tu, ma", f"    vmv.s.x v7, {value}"))
