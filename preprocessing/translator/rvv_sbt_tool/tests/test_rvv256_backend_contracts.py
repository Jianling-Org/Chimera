# SPDX-License-Identifier: Apache-2.0
"""RVV256 state metadata and immediate validation regressions."""

import re

import pytest

from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv256.backend import RVV256Dispatcher
from riscv.extensions.rvv.backends.rvv256.specs import build_rvv256_registry
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.extensions.rvv.translation.contracts import InstructionValidationError
from riscv.frontend.parser import AsmParser
from rvv_sbt_rvv import translate
from test_review_arithmetic_execution import _compare
from test_rvv256_vstart import riscv_tools


@pytest.mark.parametrize("wide", [False, True])
@pytest.mark.parametrize("opcode", [
    "vse8.v", "vse16.v", "vse32.v", "vse64.v",
    "vsse32.v", "vsse64.v",
    "vsseg2e32.v", "vsseg2e64.v", "vsseg4e64.v",
    "vssseg2e32.v", "vssseg2e64.v",
    "vs1r.v", "vs2r.v", "vs4r.v", "vs8r.v", "vsm.v",
])
def test_stores_only_read_vector_state(wide, opcode):
    spec = build_rvv256_registry(wide_lmul=wide).require(opcode)
    assert "vreg" in spec.state_reads
    assert spec.state_writes == frozenset({"vstart"})


@pytest.mark.parametrize("wide", [False, True])
@pytest.mark.parametrize("opcode", [
    "vsub.vv", "vsll.vi", "vsrl.vi", "vsra.vi", "vsext.vf2", "vslidedown.vi",
    "vle32.v", "vlse32.v", "vlseg2e32.v", "vl1r.v", "vl8r.v", "vlm.v",
])
def test_vector_results_still_declare_state_writes(wide, opcode):
    spec = build_rvv256_registry(wide_lmul=wide).require(opcode)
    assert "vreg" in spec.state_writes


@pytest.mark.parametrize("wide", [False, True])
@pytest.mark.parametrize("literal,value", [
    *((str(value), value) for value in range(32)),
    ("+0", 0), ("-0", 0), ("01", 1), ("010", 8), ("037", 31),
    ("0x1f", 31), ("0X1F", 31), ("0b11111", 31), ("0B1", 1), ("+0x1", 1),
])
def test_arithmetic_shift_normalizes_valid_uimm5(wide, literal, value):
    instruction = AsmParser().parse_string(f"vsra.vi v8,v16,{literal}")[0]
    dispatcher = RVV256Dispatcher(wide_lmul=wide)
    state = StateTracker(vlenb=128)
    state.apply_init_vtype("sew=32,lmul=1,tu,mu")
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout(vlenb=128))
    plan = dispatcher.plan(context)
    assert plan.normalized_operands == ("v8", "v16", str(value))
    assert instruction.operands[2] == literal
    result = dispatcher.lower(context, plan)
    assert result.is_lowered
    shifts = re.findall(r"^\s+vsra\.vi\s+v\d+,\s*v\d+,\s*(\S+)",
                        "\n".join(result.assembly_lines), re.MULTILINE)
    assert shifts and set(shifts) == {str(value)}


@pytest.mark.parametrize("wide", [False, True])
@pytest.mark.parametrize("literal", ["-1", "-01", "32", "0x20", "040", "0b100000", "08", "bad"])
def test_arithmetic_shift_rejects_invalid_uimm5_before_lowering(wide, literal):
    instruction = AsmParser().parse_string(f"vsra.vi v8,v16,{literal}")[0]
    dispatcher = RVV256Dispatcher(wide_lmul=wide)
    state = StateTracker(vlenb=128)
    state.apply_init_vtype("sew=32,lmul=1,tu,mu")
    context = dispatcher.make_context(instruction, state, SimulatedStateLayout(vlenb=128))
    with pytest.raises(InstructionValidationError, match="uimm5"):
        dispatcher.plan(context)
    assembly = translate([instruction], init_vtype="sew=32,lmul=1", raw=True,
                         wide_lmul=wide)
    assert "RVV256 fallback" in assembly
    assert not re.search(r"^\s+vsra\.vi\s", assembly, re.MULTILINE)


@pytest.mark.parametrize("backend", ["wide", "conservative"])
@pytest.mark.parametrize("sew", [32, 64])
@pytest.mark.parametrize("literal", ["010", "0x1f"])
def test_arithmetic_shift_radix_matches_native(tmp_path, riscv_tools, backend, sew, literal):
    _compare(tmp_path, riscv_tools, f"vsra.vi v8,v16,{literal}",
             backend=backend, sew=sew)
