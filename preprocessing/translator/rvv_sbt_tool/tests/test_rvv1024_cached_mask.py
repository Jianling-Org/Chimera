# SPDX-License-Identifier: Apache-2.0
"""Narrow mask execution keeps a full 32-byte instruction-local commit."""

import pytest

from riscv.frontend.parser import AsmParser
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition import cache
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from test_rvv1024_uniform_vl import execute_vl_effects


def lower(command, *, ready=True, vtype="sew=8,lmul=0.5,tu,mu"):
    instruction = AsmParser().parse_string(command)[0]
    state = StateTracker(vlenb=32)
    state.apply_init_vtype(vtype)
    dispatcher = RVV1024Dispatcher(entry_ready=ready, cache_enabled=True)
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout())
    result = dispatcher.lower(context, dispatcher.plan(context))
    assert result.is_lowered
    lines = [line.split("#")[0].strip() for line in result.assembly_lines]
    return result, [line for line in lines if line]


@pytest.mark.parametrize("source", range(32))
@pytest.mark.parametrize("destination", (0, 26))
@pytest.mark.parametrize("immediate", (-16, 0, 15))
def test_mask_compare_uses_source_vlmax_and_commits_all_source_mask_bytes(source, destination, immediate):
    result, lines = lower(f"vmseq.vi v{destination}, v{source}, {immediate}")
    bank, _ = cache._bank(f"v{destination}", 8)
    source_bank, offset = cache._bank(f"v{source}", 16)
    assert lines[:2] == ["vmv.x.s t0, v7", f"vmv1r.v v8, {bank}"]
    if offset:
        assert "vsetivli zero, 8, e16, m1, ta, ma" in lines
        extraction = f"vslidedown.vi v10, {source_bank}, 16"
        assert extraction in lines
        for vl in (0, 1, 16):
            execution = execute_vl_effects(lines[:lines.index(extraction)], vl, 8, include_type=True)
            assert execution[:3] == (8, 64, vl)
            assert execution[3] & 0x3f == 8
        operand = "v10"
        assert "v10" in result.clobbered_vregs
    else:
        operand = source_bank
        assert not any(line.startswith(("vslidedown", "vmv.v.v")) for line in lines)
        assert "v10" not in result.clobbered_vregs
    operation = f"vmseq.vi v8, {operand}, {immediate}"
    assert operation in lines
    operation_index = lines.index(operation)
    commit_index = lines.index("vse16.v v8, (t6)")
    assert operation_index < commit_index
    assert lines[commit_index + 1] == f"vslideup.vi {bank}, v8, 0"
    for vl in (0, 1, 7, 15, 16):
        assert execute_vl_effects(lines[:operation_index], vl, 8, include_type=True) == (vl, 16, vl, 5)
        assert execute_vl_effects(lines[:commit_index], vl, 8, include_type=True) == (16, 16, vl, 14)
        assert execute_vl_effects(lines, vl, 8, include_type=True) == (vl, 16, vl, 5)
    assert not any(line.startswith(("li t0", "addi t0", "csrr", "csrw")) for line in lines)
    assert result.clobbered_gprs == {"t0"}
    assert "v7" not in result.clobbered_vregs


@pytest.mark.parametrize("source", (0, 1, 3, 31))
@pytest.mark.parametrize("policy", ("tu,mu", "tu,ma", "ta,mu", "ta,ma"))
def test_all_source_policies_seed_old_mask_before_compare_and_preserve_pair_neighbour(source, policy):
    _, lines = lower(f"vmseq.vi v0, v{source}, 0", vtype=f"sew=8,lmul=0.5,{policy}")
    assert lines[1] == "vmv1r.v v8, v16"
    assert "vsetivli zero, 16, e16, mf4, tu, mu" in lines
    commit_index = lines.index("vse16.v v8, (t6)")
    assert lines[commit_index + 1] == "vslideup.vi v16, v8, 0"
    for vl in (0, 1, 16):
        assert execute_vl_effects(lines, vl, 8, include_type=True) == (vl, 16, vl, 5)


@pytest.mark.parametrize("encoded,signed", (("16", -16), ("31", -1), ("0x10", -16)))
def test_unsigned_simm5_encoding_is_normalized(encoded, signed):
    _, lines = lower(f"vmseq.vi v0, v3, {encoded}")
    assert f"vmseq.vi v8, v1, {signed}" in lines


@pytest.mark.parametrize("command,options", (
    ("vmseq.vi v1, v3, 0", {}),
    ("vmseq.vi v28, v3, 0", {}),
    ("vmseq.vi v0, v3, 0", {"ready": False}),
    ("vmseq.vi v0, v3, 0", {"vtype": "sew=16,lmul=1,tu,mu"}),
))
def test_existing_entry_and_destination_restrictions_remain(command, options):
    result, _ = lower(command, **options)
    assert not any("Write-through cached" in line for line in result.assembly_lines)
