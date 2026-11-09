# SPDX-License-Identifier: Apache-2.0
"""Check verification profiles against actual generated instructions."""

from dataclasses import replace
import importlib.util
from pathlib import Path
import sys

import pytest


_PATH = Path(__file__).resolve().parents[1] / "verify/rvv256_wide/run_verify.py"
_SPEC = importlib.util.spec_from_file_location("ocr_profile_runner", _PATH)
runner = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = runner
_SPEC.loader.exec_module(runner)


def assembly(case, *, wide_lmul=None):
    return runner.translate(
        runner.AsmParser().parse_string(case.command), init_vtype=case.vtype,
        func_name="translated_func", tls_state=False,
        wide_lmul=case.wide_lmul if wide_lmul is None else wide_lmul,
    )


@pytest.mark.parametrize("name", sorted(runner.CASES))
def test_registered_case_accepts_its_actual_profile(name):
    case = runner.CASES[name]
    assert runner.expected_optimization(case, assembly(case))


@pytest.mark.parametrize("name", [
    "default_vmseq_vi_e8_m1", "default_vmor_mm_alias", "default_vfirst_m",
    "default_vcpop_m", "default_vl4re32", "vmv4r", "vs8r",
])
def test_native_implementation_rejects_opposite_profile(name):
    case = runner.CASES[name]
    wrong = assembly(case, wide_lmul=not case.wide_lmul)
    assert not runner.expected_optimization(case, wrong)
    assert runner.expected_optimization(replace(case, wide_lmul=not case.wide_lmul), wrong)


@pytest.mark.parametrize("name", ["default_vmseq_vi_e8_m1", "default_vl4re32"])
def test_expected_comments_cannot_disguise_opposite_profile(name):
    case = runner.CASES[name]
    correct = assembly(case)
    wrong = assembly(case, wide_lmul=True)
    comments = ["# " + line.strip() for line in correct.splitlines()]
    instructions = [line.split("#", 1)[0] for line in wrong.splitlines()]
    assert not runner.expected_optimization(case, "\n".join(comments + instructions))


@pytest.mark.parametrize("mutation", ["missing-store", "wrong-width"])
def test_whole_profile_requires_complete_transfer(mutation):
    case = runner.CASES["default_vl4re32"]
    correct = assembly(case)
    if mutation == "missing-store":
        wrong = "\n".join(line for line in correct.splitlines() if "vs8r.v" not in line)
    else:
        wrong = correct.replace("vl8re32.v", "vl4re32.v")
    assert not runner.expected_optimization(case, wrong)


def test_shared_native_implementation_remains_valid_in_both_profiles():
    case = runner.CASES["vsseg4e64"]
    wide = assembly(case)
    conservative = assembly(case, wide_lmul=False)
    assert wide == conservative
    assert runner.expected_optimization(case, wide)
    assert runner.expected_optimization(replace(case, wide_lmul=False), conservative)


@pytest.mark.parametrize("name", [
    "default_masked_vadd_vi_e8_m2", "default_masked_vrsub_vi_e8_m1",
    "default_masked_vle32_m8", "default_masked_vsse32_positive",
])
def test_direct_mask_load_is_covered_by_registered_masked_operations(name):
    case = runner.CASES[name]
    generated = assembly(case)
    assert case.command.endswith("v0.t")
    assert any(insn.opcode == "vlm.v" for insn in runner.AsmParser().parse_string(generated))
    assert runner.expected_optimization(case, generated)


def test_translate_rejects_wrong_profile_before_writing_artifacts(tmp_path, monkeypatch):
    case = runner.CASES["default_vl4re32"]
    wrong = assembly(case, wide_lmul=True)
    monkeypatch.setattr(runner, "ARTIFACT_ROOT", tmp_path)
    monkeypatch.setattr(runner, "translate", lambda *args, **kwargs: wrong)
    with pytest.raises(SystemExit, match="conservative"):
        runner.translate_case(case)
    assert not (case.directory / "translated.s").exists()
    assert not (case.directory / "main.c").exists()
