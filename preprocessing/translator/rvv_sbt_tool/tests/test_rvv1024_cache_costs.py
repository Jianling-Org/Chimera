# SPDX-License-Identifier: Apache-2.0
"""Instruction-local cache preservation and structured refresh contracts."""

import pytest

from riscv.frontend.parser import AsmParser
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition import cache
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.extensions.rvv.translation.temps import (
    capture_clobbers, current_vector_clobbers, record_vreg_group,
)
from test_rvv1024_uniform_vl import execute_vl_effects


def lower(command, vtype="sew=16,lmul=1,tu,mu", ready=True):
    instruction = AsmParser().parse_string(command)[0]
    state = StateTracker(vlenb=32)
    state.apply_init_vtype(vtype)
    dispatcher = RVV1024Dispatcher(entry_ready=ready, cache_enabled=True)
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout())
    plan = dispatcher.plan(context)
    result = dispatcher.lower(context, plan)
    return context, plan, result, "\n".join(result.assembly_lines)


def test_private_layout_covers_every_source_byte_once():
    occupied = set()
    for source in range(32):
        target, offset = cache._bank(f"v{source}", 8)
        for byte in range(offset, offset + 32):
            assert (target, byte) not in occupied
            occupied.add((target, byte))
    assert len(occupied) == 1024
    assert {target for target, _ in occupied} == {f"v{i}" for i in range(12, 30)} | {"v1", "v2", "v3"}
    for source in (3, 5, 7):
        assert all((f"v{16 + source // 2}", byte) not in occupied for byte in range(32, 64))


def test_capture_snapshot_is_immutable_and_nested_scopes_are_isolated():
    with pytest.raises(RuntimeError, match="active lowering"):
        current_vector_clobbers()
    with capture_clobbers():
        record_vreg_group("v16", 2)
        snapshot = current_vector_clobbers()
        with capture_clobbers():
            record_vreg_group("v24", 1)
            assert current_vector_clobbers() == {"v24"}
        assert current_vector_clobbers() == snapshot == {"v16", "v17"}


def test_refresh_repairs_both_guest_writes_and_destroyed_private_registers():
    context, plan, _, _ = lower("vmseq.vi v31, v1, 0", "sew=8,lmul=0.5,tu,mu")
    with capture_clobbers():
        record_vreg_group("v16", 1)
        lines = []
        cache.refresh(lines, context, plan, "t0", "t1")
    assembly = "\n".join(lines)
    assert "vl1re8.v v15" in assembly  # Source v31 was updated.
    assert "vl1re8.v v16" in assembly  # Source v0/v1 cache was used as scratch.
    assert "vl1re8.v v17" not in assembly
    assert "vmv.s.x v7, t0" in assembly


@pytest.mark.parametrize("register", range(28, 32))
def test_direct_accumulators_commit_without_borrowing_a_gpr(register):
    _, _, result, assembly = lower(f"vmacc.vx v{register}, a1, v5")
    assert not result.clobbered_gprs
    assert f"vmacc.vx v{register-16}, a1, v2" in assembly
    assert f"vse16.v v{register-16}, (t6)" in assembly
    assert "vmv.x.s" not in assembly
    assert "vslideup" not in assembly
    for vl in (0, 1, 7, 15, 16):
        assert execute_vl_effects(result.assembly_lines, vl, 16, include_type=True) == (vl, 16, vl, 14)


@pytest.mark.parametrize("command", (
    "vsetvli t6, a0, e8, mf2, tu, mu",
    "vsetivli t6, 0, e16, m1, tu, mu",
    "vsetvl t6, a0, a1",
))
def test_configuration_updates_vl_cache_before_committing_t6(command):
    _, _, _, assembly = lower(command)
    assert "vmv.s.x v7" in assembly
    assert assembly.index("vmv.s.x v7") < assembly.index("mv      t6,")


def test_preserving_configuration_keeps_the_vl_cache():
    _, _, _, assembly = lower("vsetvli zero, zero, e8, mf2, tu, mu")
    assert "vmv.s.x v7" not in assembly


@pytest.mark.parametrize("command,vtype", (
    ("vmv2r.v v30, v0", "sew=16,lmul=1,tu,mu"),
    ("vwmacc.vv v28, v1, v2", "sew=16,lmul=1,tu,mu"),
    ("vfmacc.vv v28, v0, v2", "sew=32,lmul=2,tu,mu"),
))
def test_groups_spanning_single_register_cache_slots_use_the_existing_handler(command, vtype):
    _, _, _, assembly = lower(command, vtype)
    assert "Write-through cached" not in assembly
    assert "vmv.s.x v7" in assembly
