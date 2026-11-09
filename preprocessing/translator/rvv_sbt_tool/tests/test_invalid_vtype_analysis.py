# SPDX-License-Identifier: Apache-2.0
"""Unsupported static configurations must stay outside known lowering cases."""

import pytest

from riscv.extensions.rvv.translation.pipeline import analyze_program
from riscv.extensions.rvv.backends.rvv1024_transition.preflight import TransitionPreflightError
from riscv.extensions.rvv.translation.contracts import UnsupportedInstructionError
from riscv.frontend.model import RVFunction, RVProgram
from riscv.frontend.parser import AsmParser
import rvv_sbt_rvv as forward
import rvv_sbt_rvv1024 as reverse


def _source(sew=128, opcode="vsetvli"):
    avl = "1" if opcode == "vsetivli" else "a1"
    return f"{opcode} a0,{avl},e{sew},m1,ta,ma\nvadd.vv v8,v16,v24"


@pytest.mark.parametrize("sew", [0, 12, 128, 1024])
def test_unsupported_sew_never_becomes_a_known_vtype(sew):
    instructions = AsmParser().parse_string(_source(sew))
    analysis = analyze_program(
        RVProgram([RVFunction("probe", 0, instructions)])
    )
    facts = analysis.for_function(0).at(4)
    assert not facts.complete_specs()
    assert all(not candidate.known_vtype for candidate in facts.possible_vtypes)
    assert any(f"unsupported SEW={sew}" in (candidate.unknown_reason or "")
               for candidate in facts.possible_vtypes)


@pytest.mark.parametrize("backend", [forward, reverse])
@pytest.mark.parametrize("opcode", ["vsetvli", "vsetivli"])
@pytest.mark.parametrize("prefix", ["", "vsetivli a0,2,e32,m1,tu,mu\n"])
def test_invalid_configuration_and_following_op_use_structured_rejection(backend, opcode, prefix):
    output = backend.translate(AsmParser().parse_string(prefix + _source(opcode=opcode)), raw=True)
    assert output.count("fallback to ebreak") == 2
    assert "supports SEW=8/16/32/64" in output
    assert "source vtype analysis contains only unknown entries" in output
    assert not any(line.lstrip().startswith("vadd.vv ") for line in output.splitlines())


@pytest.mark.parametrize("backend", [forward, reverse])
def test_program_mode_preserves_rejection_for_invalid_configuration(backend):
    function = RVFunction("probe", 0, AsmParser().parse_string(_source()))
    output = backend.translate_program(RVProgram([function]))
    assert "fallback to ebreak" in output
    assert "e128" in output


@pytest.mark.parametrize("backend", [forward, reverse])
def test_strict_entry_rejects_invalid_config_with_a_source_diagnostic(backend):
    function = RVFunction("probe", 0, AsmParser().parse_string(_source()))
    with pytest.raises((UnsupportedInstructionError, TransitionPreflightError), match="e128"):
        backend.translate_function(function, strict=True)


@pytest.mark.parametrize("backend", [forward, reverse])
def test_valid_configuration_recovers_analysis_after_invalid_one(backend):
    source = ("vsetivli a0,1,e128,m1,tu,mu\n"
              "vsetivli a0,2,e32,m1,tu,mu\nvadd.vv v8,v16,v24")
    output = backend.translate(AsmParser().parse_string(source), raw=True)
    assert output.count("fallback to ebreak") == 1
    assert any(line.lstrip().startswith("vadd.vv ") for line in output.splitlines())


@pytest.mark.parametrize("backend", [forward, reverse])
def test_invalid_branch_does_not_poison_valid_runtime_case(backend):
    source = ("beqz a0,.Lbad\nvsetivli a1,2,e32,m1,tu,mu\nj .Ljoin\n"
              ".Lbad:\nvsetivli a1,1,e128,m1,tu,mu\n"
              ".Ljoin:\nvadd.vv v8,v16,v24")
    output = backend.translate(AsmParser().parse_string(source), raw=True)
    assert "runtime vtype dispatch" in output
    assert any(line.lstrip().startswith("vadd.vv ") for line in output.splitlines())
