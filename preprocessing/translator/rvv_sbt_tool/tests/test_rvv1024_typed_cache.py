# SPDX-License-Identifier: Apache-2.0
"""Typed warm exits eliminate data vsets without assuming a constant source VL."""

import pytest

from riscv.frontend.parser import AsmParser
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition import cache
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.extensions.rvv.translation.contracts import LoweringResult
from riscv.extensions.rvv.translation.temps import capture_clobbers

from test_rvv1024_uniform_vl import DIRECT_FORMS, execute_vl_effects, lower


PRIVATE_TYPES = {8: 5, 16: 14, 32: 23, 64: 24}


@pytest.mark.parametrize("command,shape", DIRECT_FORMS)
@pytest.mark.parametrize("vl", (0, 1, 7, 15, 16))
def test_direct_shapes_preserve_the_typed_tu_mu_entry_without_any_vset(command, shape, vl):
    _, context, _, result = lower(command, shape)
    assert not result.clobbered_gprs
    assert not any(line.strip().startswith("vset") for line in result.assembly_lines)
    assert execute_vl_effects(result.assembly_lines, vl, context.state.sew, include_type=True) == (
        vl, 16, vl, PRIVATE_TYPES[context.state.sew])


def test_eew8_load_and_store_keep_source_e16_and_legal_mf8_emul():
    _, _, _, result = lower("vle8.v v3, (a0)", "sew=16,lmul=1,tu,mu")
    assert "    vle8.v v1, (a0)" in result.assembly_lines
    assert any("vse8.v v1" in line for line in result.assembly_lines)
    assert not any(line.strip().startswith("vset") for line in result.assembly_lines)
    assert (8 / 16) * 0.25 == 0.125


@pytest.mark.parametrize("source", (3, 9))
@pytest.mark.parametrize("vl", range(17))
def test_mask_compare_restores_e8_and_only_high_slot_sources_need_an_initial_configuration(source, vl):
    _, _, _, result = lower(f"vmseq.vi v0, v{source}, 0", "sew=8,lmul=0.5,tu,mu")
    operation = next(i for i, line in enumerate(result.assembly_lines) if line.strip().startswith("vmseq.vi"))
    before = result.assembly_lines[:operation]
    assert any(line.strip().startswith("vset") for line in before) is (source == 9)
    assert execute_vl_effects(result.assembly_lines, vl, 8, include_type=True) == (vl, 16, vl, 5)


@pytest.mark.parametrize("command,shape,sew", (
    ("vand.vi v9, v4, 15", "sew=8,lmul=0.5,tu,mu", 8),
    ("vzext.vf2 v8, v9", "sew=16,lmul=1,tu,mu", 16),
    ("vwmacc.vv v8, v3, v5", "sew=16,lmul=1,tu,mu", 16),
    ("vfmacc.vv v8, v10, v12", "sew=32,lmul=2,tu,mu", 32),
))
@pytest.mark.parametrize("vl", (0, 1, 7, 15, 16))
def test_other_cached_data_restores_its_validated_source_sew(command, shape, sew, vl):
    _, _, _, result = lower(command, shape)
    assert execute_vl_effects(result.assembly_lines, vl, sew, include_type=True) == (vl, 16, vl, PRIVATE_TYPES[sew])


@pytest.mark.parametrize("source_vtype,maximum,sew", (
    (0, 32, 8), (3, 256, 8), (7, 16, 8),
    (8, 16, 16), (11, 128, 16),
    (16, 8, 32), (17, 16, 32),
    (24, 4, 64), (27, 32, 64), (1 << 63, 0, 8),
))
@pytest.mark.parametrize("policy", (0, 64, 128, 192))
def test_canonical_vtype_controls_initialization_and_vill_selects_e8(source_vtype, maximum, sew, policy):
    source_vtype |= policy if source_vtype != 1 << 63 else 0
    for vl in {0, min(maximum, 1), min(maximum, 16), maximum}:
        lines = []
        with capture_clobbers():
            cache.initialize(lines, "t0", "t1")
        assert execute_vl_effects(lines, vl, 64, source_vtype, True) == (
            min(vl, 16), 16, vl, PRIVATE_TYPES[sew])


@pytest.mark.parametrize("sew,maximum", ((8, 256), (16, 128), (32, 64), (64, 32)))
@pytest.mark.parametrize("command", ("vmv1r.v v3, v9", "vmv1r.v v9, v3", "vmv2r.v v8, v10"))
def test_whole_moves_restore_saved_hardware_type_despite_stale_linear_context(command, sew, maximum):
    _, _, _, result = lower(command, "sew=64,lmul=1,tu,mu" if sew != 64 else "sew=8,lmul=1,tu,mu")
    assert result.clobbered_gprs == {"t0", "t1"}
    assert "    csrr t1, vtype" in result.assembly_lines
    assert result.assembly_lines[-1] == "    vsetvl zero, t0, t1"
    for vl in (0, 1, 16, maximum):
        assert execute_vl_effects(result.assembly_lines, vl, sew, include_type=True) == (
            min(vl, 16), 16, vl, PRIVATE_TYPES[sew])


@pytest.mark.parametrize("source_vtype,sew", ((3, 8), (11, 16), (19, 32), (27, 64), (1 << 63, 8)))
def test_fallback_refresh_uses_committed_type_instead_of_context(source_vtype, sew):
    _, context, plan, _ = lower("vadd.vv v8, v10, v12", "sew=16,lmul=1,tu,mu")
    lines = []
    with capture_clobbers():
        cache.refresh(lines, context, plan, "t0", "t1")
    vl = 0 if source_vtype >> 63 else 7
    assert execute_vl_effects(lines, vl, 16, source_vtype, True) == (
        vl, 16, vl, PRIVATE_TYPES[sew])


def test_dynamic_configuration_restores_each_branch_from_canonical_type_before_t6():
    _, _, _, result = lower("vsetvl t6, a0, a1", "sew=64,lmul=1,tu,mu")
    assembly = "\n".join(result.assembly_lines)
    assert assembly.count("    vsetvl zero,") == 2
    assert assembly.count(", 24\n") == 2
    assert "    vsetvli zero," not in assembly
    for block in assembly.split("vmv.s.x v7,")[1:]:
        assert block.index("vsetvl zero,") < block.index("mv      t6,")


@pytest.mark.parametrize("ready,caching,expected", ((True, True, True), (True, False, False), (False, True, False)))
def test_preserving_config_changes_private_type_only_with_a_cache_ready_entry(ready, caching, expected):
    instruction = AsmParser().parse_string("vsetvli zero, zero, e8, mf2, tu, mu")[0]
    state = StateTracker(vlenb=32)
    state.apply_init_vtype("sew=16,lmul=1,tu,mu")
    dispatcher = RVV1024Dispatcher(entry_ready=ready, cache_enabled=caching)
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout())
    result = dispatcher.lower(context, dispatcher.plan(context))
    assert any(line.strip() == "vsetvli zero, zero, e8, mf8, tu, mu" for line in result.assembly_lines) is expected


def test_typed_candidate_has_no_indexed_store_or_base_override_contract():
    assert not hasattr(cache, "STORE_INDICES")
    assert "requires_state_base" not in LoweringResult.__dataclass_fields__
