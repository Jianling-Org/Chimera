# SPDX-License-Identifier: Apache-2.0
"""Fractional execution preserves physical cache tails and uses legal EMULs."""

import re

import pytest

from riscv.frontend.parser import AsmParser
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.extensions.rvv.translation.block import VectorBlockEmitter
from riscv.extensions.rvv.translation.contracts import InstructionValidationError
from test_rvv1024_uniform_vl import execute_vl_effects


def lower(command, vtype="sew=16,lmul=1,tu,mu", ready=True):
    instruction = AsmParser().parse_string(command)[0]
    state = StateTracker(vlenb=32)
    state.apply_init_vtype(vtype)
    dispatcher = RVV1024Dispatcher(entry_ready=ready, cache_enabled=True)
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout())
    result = dispatcher.lower(context, dispatcher.plan(context))
    assert result.is_lowered
    lines = [line.split("#")[0].strip() for line in result.assembly_lines]
    return instruction, result, [line for line in lines if line]


@pytest.mark.parametrize("command,source_shape,sew,lmul", (
    ("vmacc.vx v28, a1, v3", "sew=16,lmul=1", 16, "mf4"),
    ("vsub.vx v4, v3, a1", "sew=16,lmul=1", 16, "mf4"),
    ("vzext.vf2 v4, v3", "sew=16,lmul=1", 16, "mf4"),
    ("vle16.v v4, (a0)", "sew=16,lmul=1", 16, "mf4"),
    ("vmv.v.i v4, -1", "sew=16,lmul=1", 16, "mf4"),
    ("vle8.v v4, (a0)", "sew=16,lmul=1", 8, "mf8"),
    ("vle8.v v4, (a0)", "sew=8,lmul=0.5", 8, "mf8"),
    ("vand.vi v4, v3, 15", "sew=8,lmul=0.5", 8, "mf8"),
    ("vsrl.vx v4, v3, a1", "sew=8,lmul=0.5", 8, "mf8"),
    ("vsll.vi v4, v3, 1", "sew=8,lmul=0.5", 8, "mf8"),
    ("vsrl.vi v4, v3, 1", "sew=8,lmul=0.5", 8, "mf8"),
    ("vor.vv v4, v3, v5", "sew=8,lmul=0.5", 8, "mf8"),
))
@pytest.mark.parametrize("source_policy", ("tu,mu", "tu,ma", "ta,mu", "ta,ma"))
def test_zero_offset_direct_operations_use_vlmax16_and_preserve_all_physical_tail(command, source_shape, sew, lmul, source_policy):
    _, result, lines = lower(command, f"{source_shape},{source_policy}")
    source_sew = int(source_shape.split(",")[0].split("=")[1])
    private_type = {8: 5, 16: 14}[source_sew]
    configs = [line for line in lines if line.startswith("vset")]
    assert not configs
    assert 1024 // sew // int(lmul[2:]) == 16
    assert not any(line.startswith("vmv.x.s") for line in lines)
    assert not any(line.startswith(("li t0", "addi t0", "csrr", "csrw", "vslide")) for line in lines)
    assert lines[-1].startswith(f"vse{sew}.v")
    assert not result.clobbered_gprs
    assert "v7" not in result.clobbered_vregs
    for vl in (0, 1, 7, 15, 16):
        assert execute_vl_effects(lines, vl, source_sew, include_type=True) == (vl, 16, vl, private_type)


@pytest.mark.parametrize("source", (0, 2, 3, 4, 5, 6, 7, 8, 26, 28, 29, 30, 31))
def test_extension_uses_legal_mf8_input_without_physical_source_destination_overlap(source):
    destination = 10 if source != 10 else 12
    _, _, lines = lower(f"vzext.vf2 v{destination}, v{source}")
    assert not any(line.startswith("vset") for line in lines)
    operation = next(line for line in lines if line.startswith("vzext.vf2"))
    destination_register, source_register = operation.split(None, 1)[1].split(", ")
    assert destination_register != source_register
    assert lines[-1] == f"vse16.v {destination_register}, (t6)"
    for vl in (0, 1, 16):
        assert execute_vl_effects(lines, vl, 16, include_type=True) == (vl, 16, vl, 14)


@pytest.mark.parametrize("command,shape", (
    ("vmacc.vx v28, a1, v9", "sew=16,lmul=1,tu,mu"),
    ("vzext.vf2 v8, v9", "sew=16,lmul=1,tu,mu"),
    ("vand.vi v4, v9, 15", "sew=8,lmul=0.5,tu,mu"),
    ("vor.vv v4, v3, v9", "sew=8,lmul=0.5,tu,mu"),
    ("vmv.v.i v9, 0", "sew=16,lmul=1,tu,mu"),
))
def test_high_slot_reads_and_non_direct_writes_keep_m1_for_slide_reach(command, shape):
    _, _, lines = lower(command, shape)
    configs = [line for line in lines if line.startswith("vset")]
    assert configs and ", m1," in configs[0]
    assert any(line.startswith("vslide") for line in lines)
    sew = int(shape.split(",")[0].split("=")[1])
    for vl in (0, 1, 16):
        for index, line in enumerate(lines):
            if line.startswith("vslide"):
                assert execute_vl_effects(lines[:index], vl, sew, include_type=True)[3] & 7 == 0
        assert execute_vl_effects(lines, vl, sew, include_type=True) == (vl, 16, vl, {8: 5, 16: 14}[sew])


def test_extension_extracts_the_high_slot_before_overwriting_the_shared_physical_bank():
    _, _, lines = lower("vzext.vf2 v8, v9")
    assert lines.index("vslidedown.vi v10, v20, 16") < lines.index("vzext.vf2 v20, v10")
    assert lines.index("vzext.vf2 v20, v10") < lines.index("vse16.v v20, (t6)")
    for vl in (0, 1, 16):
        assert execute_vl_effects(lines, vl, 16, include_type=True) == (vl, 16, vl, 14)


@pytest.mark.parametrize("destination,source", ((3, 3), (4, 3), (28, 7)))
def test_fractional_masked_add_uses_v0_snapshot_and_preserves_masked_off_cache_elements(destination, source):
    _, _, lines = lower(f"vadd.vi v{destination}, v{source}, 1, v0.t")
    assert not any(line.startswith("vset") for line in lines)
    snapshot = lines.index("vmv1r.v v0, v16")
    operation = next(line for line in lines if line.startswith("vadd.vi"))
    assert not operation.startswith("vadd.vi v0,")
    assert snapshot < lines.index(operation) < len(lines) - 1
    assert lines[-1].startswith("vse16.v")
    for vl in (0, 1, 16):
        assert execute_vl_effects(lines, vl, 16, include_type=True) == (vl, 16, vl, 14)


def test_guest_masked_v0_destination_remains_rejected_before_cache_lowering():
    with pytest.raises(InstructionValidationError, match="must not overlap v0"):
        lower("vadd.vi v0, v3, 1, v0.t")


@pytest.mark.parametrize("command,shape", (
    ("vmv1r.v v3, v9", "sew=16,lmul=1,tu,mu"),
    ("vwmacc.vv v8, v3, v5", "sew=16,lmul=1,tu,mu"),
    ("vfwcvt.f.f.v v8, v3", "sew=16,lmul=1,tu,mu"),
    ("vfmacc.vv v8, v10, v12", "sew=32,lmul=2,tu,mu"),
))
def test_other_instruction_families_keep_their_existing_target_group_contract(command, shape):
    _, _, lines = lower(command, shape)
    configs = [line for line in lines if line.startswith("vset")]
    assert configs and ", m1," in configs[0]
    sew = int(shape.split(",")[0].split("=")[1])
    for vl in (0, 1, 16):
        if command.startswith("vmv1r.v"):
            commit = next(index for index, line in enumerate(lines) if line.startswith("vse8.v"))
            before = execute_vl_effects(lines[:commit], vl, sew, include_type=True)
            assert before[:2] == (32, 128) and before[3] & 0x3f == 0
        else:
            opcode = command.split()[0]
            operation = next(index for index, line in enumerate(lines) if line.startswith(opcode + " "))
            assert execute_vl_effects(lines[:operation], vl, sew, include_type=True)[3] & 7 == 0
        assert execute_vl_effects(lines, vl, sew, include_type=True) == (vl, 16, vl, {16: 14, 32: 23}[sew])


@pytest.mark.parametrize("address", ("t6", "sp"))
def test_fractional_load_preserves_original_address_register_before_tls_and_stack_changes(address):
    instruction, result, _ = lower(f"vle8.v v3, ({address})")
    lines = VectorBlockEmitter(StateAccessEmitter()).wrap(instruction, result)
    assembly = "\n".join(lines)
    load = re.search(r"vle8.v v1, \((\w+)\)", assembly)
    assert load and load[1] not in {"t6", "sp"}
    assert "vse8.v v1, (t6)" in assembly
    assert re.search(r"\bld\s+t6,\s+\d+\(sp\)", assembly)


def test_cold_entry_still_builds_split_and_vl_caches_before_becoming_ready():
    _, result, _ = lower("vmacc.vx v28, a1, v3", ready=False)
    assembly = "\n".join(result.assembly_lines)
    assert "Write-through cached" not in assembly
    assert "vsetivli zero, 1, e64, m1, tu, ma" in assembly
    assert "vmv.s.x v7" in assembly
    assert all(f"vslidedown.vi v{index}," in assembly for index in (1, 2, 3))
