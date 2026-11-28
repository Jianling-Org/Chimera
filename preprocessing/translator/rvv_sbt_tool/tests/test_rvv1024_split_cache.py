# SPDX-License-Identifier: Apache-2.0
"""Split hot source registers retain one current private copy per source byte."""

import pytest

from riscv.frontend.parser import AsmParser
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition import cache
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.extensions.rvv.translation.temps import capture_clobbers, record_vreg_group
from test_rvv1024_uniform_vl import execute_vl_effects


def prepare(command, vtype="sew=16,lmul=1,tu,mu", ready=True):
    instruction = AsmParser().parse_string(command)[0]
    state = StateTracker(vlenb=32)
    state.apply_init_vtype(vtype)
    dispatcher = RVV1024Dispatcher(entry_ready=ready, cache_enabled=True)
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout())
    return dispatcher, context, dispatcher.plan(context)


def lower(command, vtype="sew=16,lmul=1,tu,mu", ready=True):
    dispatcher, context, plan = prepare(command, vtype, ready)
    result = dispatcher.lower(context, plan)
    assert result.is_lowered
    return result, "\n".join(result.assembly_lines)


def test_layout_covers_each_source_byte_once_and_leaves_old_high_slots_unused():
    occupied = set()
    for source in range(32):
        target, offset = cache._bank(f"v{source}", 8)
        slot = {(target, byte) for byte in range(offset, offset + 32)}
        assert not occupied & slot
        occupied.update(slot)
    assert len(occupied) == 1024
    for source, target in ((3, "v1"), (5, "v2"), (7, "v3")):
        assert cache._bank(f"v{source}", 8) == (target, 0)
        assert all((target, byte) in occupied for byte in range(32))
        assert all((f"v{16 + source // 2}", byte) not in occupied for byte in range(32, 64))


@pytest.mark.parametrize("source,target", ((3, "v1"), (5, "v2"), (7, "v3")))
@pytest.mark.parametrize("destination", range(28, 32))
def test_mac_reads_the_single_cache_operand_without_copy_or_slide(source, target, destination):
    result, assembly = lower(f"vmacc.vx v{destination}, a1, v{source}")
    assert f"vmacc.vx v{destination-16}, a1, {target}" in assembly
    assert f"vse16.v v{destination-16}, (t6)" in assembly
    assert "vslidedown" not in assembly and "vmv.v.v" not in assembly
    assert "vslideup" not in assembly
    assert not result.clobbered_gprs
    assert target not in result.clobbered_vregs
    for vl in (0, 1, 16):
        assert execute_vl_effects(result.assembly_lines, vl, 16, include_type=True) == (vl, 16, vl, 14)


@pytest.mark.parametrize("source,target", ((3, "v1"), (5, "v2"), (7, "v3")))
@pytest.mark.parametrize("opcode,operand", (("vand.vi", "15"), ("vsrl.vx", "a1"), ("vsll.vi", "1")))
def test_single_slot_producer_updates_in_place_and_commits_immediately(source, target, opcode, operand):
    result, assembly = lower(f"{opcode} v{source}, v{source}, {operand}", "sew=8,lmul=0.5,tu,mu")
    assert f"{opcode} {target}, {target}, {operand}" in assembly
    assert f"vse8.v {target}, (t6)" in assembly
    assert "vslideup" not in assembly and "vslidedown" not in assembly
    assert not result.clobbered_gprs
    assert target in result.clobbered_vregs
    for vl in (0, 1, 16):
        assert execute_vl_effects(result.assembly_lines, vl, 8, include_type=True) == (vl, 16, vl, 5)


@pytest.mark.parametrize("source,target", ((3, "v1"), (5, "v2"), (7, "v3")))
def test_masked_single_slot_update_keeps_architectural_mask_in_v0(source, target):
    _, assembly = lower(f"vadd.vi v{source}, v{source}, 1, v0.t")
    assert "vmv1r.v v0, v16" in assembly
    assert f"vadd.vi {target}, {target}, 1, v0.t" in assembly
    assert f"vse16.v {target}, (t6)" in assembly


@pytest.mark.parametrize("command,vtype", (
    ("vmv2r.v v2, v8", "sew=16,lmul=1,tu,mu"),
    ("vmv2r.v v8, v4", "sew=16,lmul=1,tu,mu"),
    ("vmv2r.v v6, v8", "sew=16,lmul=1,tu,mu"),
    ("vwmacc.vv v2, v8, v10", "sew=16,lmul=1,tu,mu"),
    ("vfwcvt.f.f.v v4, v8", "sew=16,lmul=1,tu,mu"),
    ("vfmul.vf v8, v6, fa0", "sew=32,lmul=2,tu,mu"),
    ("vfcvt.f.x.v v2, v8", "sew=32,lmul=2,tu,mu"),
    ("vfmacc.vv v8, v4, v10", "sew=32,lmul=2,tu,mu"),
))
def test_multi_register_groups_crossing_split_slots_use_the_existing_handler(command, vtype):
    _, assembly = lower(command, vtype)
    assert "Write-through cached" not in assembly


def test_widening_single_register_sources_can_read_split_slots():
    _, assembly = lower("vwmacc.vv v8, v3, v5")
    assert "Write-through cached" in assembly
    assert "vwmacc.vv v8, v1, v2" in assembly


def test_cold_entry_initializes_all_three_split_slots():
    result, assembly = lower("vmacc.vx v28, a1, v3", ready=False)
    assert {"v1", "v2", "v3"} <= result.clobbered_vregs
    for source, target in ((3, "v1"), (5, "v2"), (7, "v3")):
        assert f"vslidedown.vi {target}, v{16 + source // 2}, 16" in assembly


@pytest.mark.parametrize("source,target", ((3, "v1"), (5, "v2"), (7, "v3")))
def test_refresh_restores_actual_split_clobbers_and_source_destinations(source, target):
    _, context, plan = prepare(f"vmseq.vi v{source}, v10, 0")
    lines = []
    with capture_clobbers():
        record_vreg_group("v3", 1)
        cache.refresh(lines, context, plan, "t0", "t1")
    assembly = "\n".join(lines)
    assert f"vl1re8.v {target}, (t1)" in assembly
    assert "vl1re8.v v3, (t1)" in assembly
    assert f"t1, t6, {source * 32}" in assembly
    assert f"vl1re8.v v{16 + source // 2}," not in assembly


def test_fallback_widening_refreshes_both_halves_of_split_destination():
    _, assembly = lower("vwmacc.vv v2, v8, v10")
    assert "vl1re8.v v17," in assembly
    assert "vl1re8.v v1," in assembly
