# SPDX-License-Identifier: Apache-2.0
"""Public entry-state and ELF symbol regressions from the OCR cleanup."""

import shutil
import subprocess
import sys
from pathlib import Path
from dataclasses import replace

import pytest

import rvv_sbt as scalar
import rvv_sbt_rvv as forward
import rvv_sbt_rvv1024 as reverse
from riscv.codegen.jal_range_fixup import (
    JalRangeFixupError,
    _raise_report_errors,
    inspect_object,
)
from riscv.extensions.rvv.analysis.model import parse_init_vtype
from riscv.extensions.rvv.translation.pipeline import analyze_program
from riscv.extensions.rvv.translation.program_store import PreparedProgramStore
from riscv.frontend.model import RVFunction, RVProgram
from riscv.frontend.parser import AsmParser


SOURCE = """
0000000000001000 <caller>:
1000: 01157557 vsetvli a0,a0,e32,m2,tu,mu
1004: 00c000ef jal ra,1010 <callee>
1008: 00008067 ret
0000000000001010 <callee>:
1010: 030c0457 vadd.vv v8,v16,v24
1014: 00008067 ret
"""


@pytest.mark.parametrize("backend", [scalar, forward, reverse])
def test_program_seed_cannot_override_callee_entry(backend):
    program = AsmParser().parse_string_program(SOURCE)
    with pytest.raises(ValueError, match="initial_vtype.*single function"):
        backend.translate_program(program, init_vtype="sew=8,lmul=1")


def test_direct_analysis_rejects_program_wide_seed():
    program = AsmParser().parse_string_program(SOURCE)
    with pytest.raises(ValueError, match="initial_vtype.*single function"):
        analyze_program(program, initial_vtype=parse_init_vtype("sew=8,lmul=1"))


@pytest.mark.parametrize("script", ["rvv_sbt.py", "rvv_sbt_rvv.py", "rvv_sbt_rvv1024.py"])
def test_cli_rejects_program_seed_before_writing_output(tmp_path, script):
    source = tmp_path / "caller.dump"
    source.write_text(SOURCE)
    output = tmp_path / "translated.S"
    result = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parents[1] / script),
         str(source), "probe", "--init-vtype", "sew=8,lmul=1", "-o", str(output)],
        capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "single function" in result.stderr
    assert not output.exists()


def test_unseeded_callee_entry_remains_unknown():
    program = AsmParser().parse_string_program(SOURCE)
    facts = analyze_program(program).for_function(0x1010).at(0x1010)
    assert facts.has_unknown_candidate()


@pytest.mark.parametrize("backend", [scalar, forward, reverse])
def test_single_function_seed_remains_supported(backend):
    output = backend.translate(
        AsmParser().parse_string("vadd.vv v8,v16,v24"),
        init_vtype="sew=32,lmul=1", raw=True,
    )
    assert output.strip()
    assert "fallback" not in output


def test_label_aliases_survive_prepared_program_storage(tmp_path):
    instructions = AsmParser().parse_string(
        "beqz a0,1f\nbeqz a1,.Lfirst\n1:\n2:\n.Lfirst:\n.Lsecond:\nret"
    )
    program = RVProgram([RVFunction("probe", 0, instructions)])
    pipeline, prepared = forward._prepare_program_translation(
        program, vlenb=128, init_vtype=None,
        state_base_mode="initial-exec", wide_lmul=True,
    )
    options = dict(vlenb=128, text_only=False, lib_name="probe", wide_lmul=True)
    expected = forward._emit_prepared_program(pipeline, prepared, **options)
    context = pipeline.emitter.control_flow.build_program_context(program.functions)
    with (tmp_path / "prepared.bin").open("w+b") as stream:
        store = PreparedProgramStore(stream, program, prepared.analysis, context)
        restored_program, restored_analysis = store.views()
        restored = replace(prepared, program=restored_program, analysis=restored_analysis)
        assert restored_program.functions[0].instructions[-1].labels == (
            "1", "2", ".Lfirst", ".Lsecond",
        )
        actual = forward._emit_prepared_program(
            pipeline, restored, program_context=store.program_context, **options,
        )
    assert actual == expected


@pytest.fixture
def elf_tools():
    assembler = shutil.which("riscv64-elf-as")
    readelf = shutil.which("riscv64-elf-readelf")
    if assembler is None or readelf is None:
        pytest.skip("RISC-V assembler and readelf are required")
    return assembler, readelf


@pytest.mark.parametrize("place", [0, 0x200000])
def test_real_undefined_symbol_is_not_address_zero(tmp_path, elf_tools, place):
    assembler, readelf = elf_tools
    source = tmp_path / "undefined.S"
    source.write_text(
        ".option norvc\n.text\n"
        f".space {place}\nchimera_j_site_1000:\nj external_target\n"
    )
    obj = tmp_path / "undefined.o"
    subprocess.run([assembler, "-march=rv64gc", str(source), "-o", str(obj)], check=True)
    report = inspect_object(obj, readelf=readelf)
    assert report.out_of_range_sites == frozenset()
    assert len(report.unclassified_issues) == 1
    issue = report.unclassified_issues[0]
    assert issue.target == "external_target"
    assert issue.target_value is None
    assert issue.delta is None
    with pytest.raises(JalRangeFixupError, match="undefined"):
        _raise_report_errors(report, prefix="probe: ")


def test_real_defined_symbol_at_zero_is_valid(tmp_path, elf_tools):
    assembler, readelf = elf_tools
    source = tmp_path / "defined.S"
    source.write_text(
        ".option norvc\n.text\n.globl defined_zero\ndefined_zero:\n"
        "nop\nchimera_j_site_1000:\nj defined_zero\n"
    )
    obj = tmp_path / "defined.o"
    subprocess.run([assembler, "-march=rv64gc", str(source), "-o", str(obj)], check=True)
    report = inspect_object(obj, readelf=readelf)
    assert not report.out_of_range_sites
    assert not report.unclassified_issues
    assert not report.branch_issues
