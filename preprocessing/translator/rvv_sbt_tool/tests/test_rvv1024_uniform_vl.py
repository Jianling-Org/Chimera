# SPDX-License-Identifier: Apache-2.0
"""A uniform hardware VL invariant avoids borrowing a GPR on direct paths."""

import re

import pytest

from riscv.frontend.parser import AsmParser
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition import cache
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.backends.rvv1024_transition.entry import outgoing_ready
from riscv.extensions.rvv.runtime.access import StateAccessEmitter
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.extensions.rvv.translation.block import VectorBlockEmitter
from riscv.extensions.rvv.translation.temps import capture_clobbers


def lower(command, shape="sew=16,lmul=1,tu,mu", ready=True):
    instruction = AsmParser().parse_string(command)[0]
    state = StateTracker(vlenb=32)
    state.apply_init_vtype(shape)
    dispatcher = RVV1024Dispatcher(entry_ready=ready, cache_enabled=True)
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout())
    plan = dispatcher.plan(context)
    result = dispatcher.lower(context, plan)
    assert result.is_lowered
    return instruction, context, plan, result


def execute_vl_effects(lines, source_vl, initial_sew=8, source_vtype=None, include_type=False):
    """Interpret only scalar/CSR effects; vector payloads are hardware-gated."""
    registers = {"t6": 0, "zero": 0}
    vector_v7 = source_vl
    sew, vlmax, vl = initial_sew, 16, min(source_vl, 16)
    hardware_type = {8: 5, 16: 14, 32: 23, 64: 24}[initial_sew]
    if source_vtype is None:
        source_vtype = {8: 0, 16: 8, 32: 16, 64: 24}[initial_sew]
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line or line.endswith(":"):
            continue
        opcode, _, arguments = line.partition(" ")
        operands = [part.strip() for part in arguments.split(",")]
        if opcode in {"vsetvli", "vsetivli", "vsetvl"}:
            if opcode == "vsetvl":
                destination, avl, type_register = operands
                next_type = registers[type_register]
                element_width = f"e{8 << ((next_type >> 3) & 7)}"
                encoded_group = next_type & 7
                group = f"mf{1 << (8 - encoded_group)}" if encoded_group & 4 else f"m{1 << encoded_group}"
            else:
                destination, avl, element_width, group = operands[:4]
                encoded_group = {"mf8": 5, "mf4": 6, "mf2": 7, "m1": 0, "m2": 1, "m4": 2, "m8": 3}[group]
                next_type = ({8: 0, 16: 8, 32: 16, 64: 24}[int(element_width[1:])]
                             | encoded_group | (64 if "ta" in operands else 0) | (128 if "ma" in operands else 0))
            next_sew = int(element_width[1:])
            multiplier = 1 / int(group[2:]) if group.startswith("mf") else int(group[1:])
            next_vlmax = int(1024 * multiplier / next_sew)
            if opcode == "vsetivli":
                requested = int(avl, 0)
            elif avl == "zero":
                assert destination == "zero" and vlmax == next_vlmax
                requested = vl
            else:
                requested = registers[avl]
            vl = min(requested, next_vlmax)
            sew, vlmax = next_sew, next_vlmax
            hardware_type = next_type
            if destination != "zero":
                registers[destination] = vl
        elif opcode == "vmv.x.s":
            assert operands[1] == "v7"
            value = vector_v7 & ((1 << sew) - 1)
            registers[operands[0]] = value - (1 << sew) if value >> (sew - 1) else value
        elif opcode == "vmv.s.x":
            assert operands[0] == "v7" and sew == 64 and vl > 0
            vector_v7 = registers[operands[1]]
        elif opcode == "csrr":
            assert operands[1] == "vtype"
            registers[operands[0]] = hardware_type
        elif opcode == "li":
            registers[operands[0]] = int(operands[1], 0)
        elif opcode == "mv":
            registers[operands[0]] = registers[operands[1]]
        elif opcode in {"add", "addi"}:
            right = registers[operands[2]] if opcode == "add" else int(operands[2], 0)
            registers[operands[0]] = registers[operands[1]] + right
        elif opcode == "andi":
            registers[operands[0]] = registers[operands[1]] & int(operands[2], 0)
        elif opcode == "srli":
            registers[operands[0]] = registers[operands[1]] >> int(operands[2], 0)
        elif opcode == "or":
            registers[operands[0]] = registers[operands[1]] | registers[operands[2]]
        elif opcode == "ld":
            offset, base = re.fullmatch(r"(-?\d+)\((\w+)\)", operands[1]).groups()
            address = registers[base] + int(offset)
            assert address in {0x1020, 0x1028}
            registers[operands[0]] = source_vl if address == 0x1020 else source_vtype
    result = (vl, vlmax, vector_v7)
    return (*result, hardware_type) if include_type else result


DIRECT_FORMS = (
    ("vmacc.vx v28, a1, v3", "sew=16,lmul=1,tu,mu"),
    ("vzext.vf2 v4, v3", "sew=16,lmul=1,tu,mu"),
    ("vsub.vx v4, v3, a1", "sew=16,lmul=1,tu,mu"),
    ("vmv.v.i v4, 0", "sew=16,lmul=1,tu,mu"),
    ("vle16.v v4, (a0)", "sew=16,lmul=1,tu,mu"),
    ("vle8.v v3, (a0)", "sew=16,lmul=1,tu,mu"),
    ("vand.vi v3, v3, 15", "sew=8,lmul=0.5,tu,mu"),
    ("vsrl.vx v4, v3, a1", "sew=8,lmul=0.5,tu,mu"),
    ("vor.vv v4, v3, v5", "sew=8,lmul=0.5,tu,mu"),
    ("vadd.vi v4, v3, 1, v0.t", "sew=16,lmul=1,tu,mu"),
)


@pytest.mark.parametrize("command,shape", DIRECT_FORMS)
@pytest.mark.parametrize("vl", range(17))
def test_direct_data_preserves_arbitrary_vl_without_a_temporary_gpr(command, shape, vl):
    instruction, context, _, result = lower(command, shape)
    assert not result.clobbered_gprs
    assert not any("vmv.x.s" in line for line in result.assembly_lines)
    assert execute_vl_effects(result.assembly_lines, vl, context.state.sew) == (vl, 16, vl)
    wrapped = "\n".join(VectorBlockEmitter(StateAccessEmitter()).wrap(instruction, result))
    assert re.findall(r"\bsd\s+(\w+),\s+\d+\(sp\)", wrapped) == ["t6"]
    assert re.findall(r"\bld\s+(\w+),\s+\d+\(sp\)", wrapped) == ["t6"]


@pytest.mark.parametrize("command,shape", (
    ("vmacc.vx v28, a1, v9", "sew=16,lmul=1,tu,mu"),
    ("vand.vi v9, v4, 15", "sew=8,lmul=0.5,tu,mu"),
    ("vzext.vf2 v8, v9", "sew=16,lmul=1,tu,mu"),
    ("vwmacc.vv v8, v3, v5", "sew=16,lmul=1,tu,mu"),
    ("vfmacc.vv v8, v10, v12", "sew=32,lmul=2,tu,mu"),
    ("vmseq.vi v0, v3, 0", "sew=8,lmul=0.5,tu,mu"),
    ("vmseq.vi v0, v9, 0", "sew=8,lmul=0.5,tu,mu"),
))
@pytest.mark.parametrize("vl", range(17))
def test_other_cached_forms_restore_vl_after_packing_or_merging(command, shape, vl):
    _, _, _, result = lower(command, shape)
    assert result.clobbered_gprs
    assert execute_vl_effects(result.assembly_lines, vl) == (vl, 16, vl)


@pytest.mark.parametrize("vl", (0, 1, 15, 16, 17, 127, 128, 255, 256))
@pytest.mark.parametrize("command", ("vmv1r.v v3, v9", "vmv1r.v v9, v3", "vmv2r.v v8, v10"))
def test_whole_moves_recover_full_cached_vl_using_an_e16_view(command, vl):
    _, _, _, result = lower(command, "sew=8,lmul=8,tu,mu")
    assert execute_vl_effects(result.assembly_lines, vl) == (min(vl, 16), 16, vl)


@pytest.mark.parametrize("vl", (0, 1, 15, 16, 17, 127, 128, 255, 256))
def test_full_initialization_normalizes_hardware_without_losing_full_source_vl(vl):
    lines = []
    with capture_clobbers():
        cache.initialize(lines, "t0", "t1")
    assert execute_vl_effects(lines, vl) == (min(vl, 16), 16, vl)


@pytest.mark.parametrize("vl", (0, 1, 16, 17, 128, 256))
def test_fallback_refresh_normalizes_after_reloading_the_committed_length(vl):
    _, context, plan, _ = lower("vadd.vv v8, v16, v24", "sew=8,lmul=8,tu,mu")
    lines = []
    with capture_clobbers():
        cache.refresh(lines, context, plan, "t0", "t1")
    assert execute_vl_effects(lines, vl) == (min(vl, 16), 16, vl)


@pytest.mark.parametrize("command", (
    "vsetvli t6, a0, e8, m8, tu, mu",
    "vsetivli t6, 0, e16, m1, tu, mu",
    "vsetvl t6, a0, a1",
))
def test_configuration_normalizes_before_committing_t6_in_every_branch(command):
    _, _, _, result = lower(command)
    lines = result.assembly_lines
    updates = [index for index, line in enumerate(lines) if "vmv.s.x v7," in line]
    assert len(updates) == (2 if command.startswith("vsetvl ") else 1)
    for index in updates:
        commit = next(position for position in range(index + 1, len(lines)) if "mv      t6," in lines[position])
        assert any(line.strip().startswith(("vsetvli", "vsetvl")) for line in lines[index + 1:commit])
        if command.startswith("vsetvl "):
            assert any("andi" in line and ", 24" in line for line in lines[index + 1:commit])


def test_preserving_configuration_and_csr_read_do_not_disturb_hardware_vl():
    for command in ("vsetvli zero, zero, e8, mf2, tu, mu", "csrr t6, vl"):
        _, context, plan, result = lower(command)
        assert not any(line.strip().startswith("vmv.s.x") for line in result.assembly_lines)
        if command.startswith("vsetvli"):
            assert "    vsetvli zero, zero, e8, mf8, tu, mu" in result.assembly_lines
        else:
            assert not any(line.strip().startswith("vset") for line in result.assembly_lines)
        assert outgoing_ready(plan.spec, result.semantic_outputs, context.entry_ready)


@pytest.mark.parametrize("command", ("csrw vstart, a0", "vsetvli tp, a0, e16, m1, tu, mu"))
def test_csr_writes_and_tp_results_still_leave_the_ready_graph(command):
    _, context, plan, result = lower(command)
    assert not outgoing_ready(plan.spec, result.semantic_outputs, context.entry_ready)


def test_cold_configuration_does_not_claim_to_initialize_the_vector_cache():
    _, context, plan, result = lower("vsetivli zero, 0, e16, m1, tu, mu", ready=False)
    assert not any("vmv.s.x v7" in line for line in result.assembly_lines)
    assert not outgoing_ready(plan.spec, result.semantic_outputs, context.entry_ready)
