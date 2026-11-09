# SPDX-License-Identifier: Apache-2.0
from dataclasses import replace
import re

import pytest

from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.backends.rvv1024_transition.lowering import TransitionLowerer
from riscv.extensions.rvv.backends.rvv1024_transition.specs import TRANSITION_REGISTRY
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.extensions.rvv.translation.contracts import MaskPolicy, VStartPolicy
from riscv.extensions.rvv.translation.lowering import AssemblyFragments
from riscv.frontend.parser import AsmParser
from rvv_sbt_rvv1024 import translate


def store_cases():
    result = []
    for spec in TRANSITION_REGISTRY:
        if "store" not in spec.category:
            continue
        stride = spec.category == "memory-store-strided" or spec.opcode.startswith("vssseg")
        for address in ("a0", "t6", "sp"):
            command = f"{spec.opcode} v8, ({address})" + (", a1" if stride else "")
            result.append(command)
            if spec.mask_policy is MaskPolicy.V0_ONLY:
                result.append(command + ", v0.t")
    return result


@pytest.mark.parametrize("command", store_cases())
def test_every_registered_store_keeps_canonical_clear_after_external_write(command):
    output = translate(AsmParser().parse_string(command), init_vtype="sew=64,lmul=1", raw=True)
    assert "Unsupported RVV" not in output
    guard = re.search(r"ld\s+(\w+),\s*0\(\w+\).*CSR.vstart\n\s*beqz\s+\1,", output)
    clear = re.search(r"sd\s+zero,\s*0\(\w+\).*源 CSR.vstart = 0", output)
    stores = list(re.finditer(r"(?m)^\s*(?:vse\d+\.v|vsse\d+\.v|vsm\.v|vss?seg\d+e\d+\.v)\s", output))
    assert guard and clear and stores
    assert guard.end() < stores[0].start() < stores[-1].start() + 1 < clear.start()
    assert "Guarded zero source vstart remains zero" not in output


@pytest.mark.parametrize("command,shape", (
    ("vadd.vv v8,v16,v24", "sew=32,lmul=1"),
    ("vfmacc.vv v8,v16,v24", "sew=32,lmul=2"),
    ("vwmacc.vv v8,v16,v24", "sew=16,lmul=1"),
    ("vnclip.wi v8,v16,1", "sew=16,lmul=1"),
    ("vle8ff.v v8,(a0)", "sew=16,lmul=1"),
    ("vlseg2e64.v v8,(a0)", "sew=64,lmul=1"),
    ("vlsseg2e32.v v8,(a0),a1", "sew=32,lmul=1"),
    ("vluxei16.v v8,(a0),v16", "sew=32,lmul=1"),
    ("vl8r.v v8,(a0)", "sew=8,lmul=1"),
    ("vmv8r.v v8,v16", "sew=8,lmul=1"),
    ("vle8.v v8,(a0),v0.t", "sew=16,lmul=1"),
    ("vmv.x.s t6,v8", "sew=32,lmul=1"),
    ("vfmv.f.s fa0,v8", "sew=32,lmul=1"),
    ("vcpop.m a0,v8", "sew=8,lmul=1"),
    ("vfredusum.vs v8,v16,v24", "sew=32,lmul=1"),
    ("vrgather.vv v8,v16,v24", "sew=32,lmul=1"),
    ("vslideup.vi v8,v16,1", "sew=32,lmul=1"),
))
def test_non_store_data_keeps_guard_and_other_state_commits(command, shape):
    output = translate(AsmParser().parse_string(command), init_vtype=shape, raw=True)
    assert "Unsupported RVV" not in output
    assert "源 CSR.vstart = 0" not in output
    guard = re.search(r"ld\s+(\w+),\s*0\(\w+\).*CSR.vstart\n\s*beqz\s+\1,", output)
    assert guard
    assert "Guarded zero source vstart remains zero" in output
    if command.startswith("vnclip"):
        assert "捕获目标执行后的 vcsr" in output
        assert re.search(r"sd\s+\w+,\s*24\(\w+\).*源 CSR.vcsr", output)
    if command.startswith("vle8ff"):
        assert re.search(r"sd\s+\w+,\s*32\(\w+\).*源 CSR.vl", output)
    if command.startswith("vmv.x.s"):
        result = re.search(r"(?m)^\s*vmv\.x\.s\s+t6,", output)
        assert result and output.index("Guarded zero source vstart") < result.start()


@pytest.mark.parametrize("command", (
    "vsetvli a0,a1,e16,m1,ta,ma", "vsetivli a0,7,e16,m1,ta,ma", "vsetvl a0,a1,a2",
))
def test_configuration_reset_is_preserved(command):
    output = translate(AsmParser().parse_string(command), init_vtype="sew=16,lmul=1", raw=True)
    assert "CSR.vstart = 0" in output


def test_source_vstart_write_is_preserved():
    output = translate(AsmParser().parse_string("csrwi vstart,5"), init_vtype="sew=16,lmul=1", raw=True)
    assert re.search(r"sd\s+\w+,\s*0\(\w+\).*源 CSR.vstart", output)
    assert "Guarded zero source vstart" not in output


def test_clear_cannot_be_removed_without_a_zero_start_entry_contract():
    instruction = AsmParser().parse_string("vadd.vv v8,v16,v24")[0]
    state = StateTracker(vlenb=32)
    state.apply_init_vtype("sew=32,lmul=1")
    dispatcher = RVV1024Dispatcher()
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout())
    plan = dispatcher.plan(context)
    plan = replace(plan, spec=replace(plan.spec, vstart_policy=VStartPolicy.ARCHITECTURAL))
    fragments = TransitionLowerer._postprocess(context, plan, AssemblyFragments(("    vsetivli zero,0,e32,m1,tu,mu",)))
    assert "源 CSR.vstart = 0" in "\n".join(fragments.body_lines)
