# SPDX-License-Identifier: Apache-2.0
"""Regress public RVV input validation and assembler literal semantics."""

from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

from riscv.extensions.rvv.backends.scalar.backend import make_scalar_profile
from riscv.extensions.rvv.backends.rvv1024_transition.preflight import TransitionPreflightError
from riscv.extensions.rvv.translation.contracts import UnsupportedInstructionError
from riscv.frontend.parser import AsmParser
from rvv_sbt import translate as scalar_translate
from rvv_sbt_rvv1024 import translate as reverse_translate
from test_review_arithmetic_execution import _compare, _translated
from test_review_forward_csr import _run as run_forward_csr
from test_review_reverse_state import _check as check_reverse_state
from test_rvv256_vstart import riscv_tools


ROOT = Path(__file__).resolve().parents[1]
BACKENDS = ("scalar", "conservative", "wide", "transition")


def translate(command, backend):
    if backend == "transition":
        return reverse_translate(
            AsmParser().parse_string(command), init_vtype="sew=32,lmul=1,tu,mu",
            raw=True, tls_state=False,
        )
    return _translated(command, 32, 1, backend)


def assert_rejected(command, backend):
    try:
        output = translate(command, backend)
    except (UnsupportedInstructionError, TransitionPreflightError):
        return
    assert "fallback" in output and "ebreak" in output, output


def assembly_body(text):
    return [line.split("#", 1)[0].strip() for line in text.splitlines()
            if line.split("#", 1)[0].strip()]


@pytest.mark.parametrize("vlenb", [0, 32, 64, 129, 256, 512])
def test_scalar_profile_and_api_reject_unsupported_state_geometry(vlenb):
    with pytest.raises(ValueError):
        make_scalar_profile(vlenb=vlenb)
    with pytest.raises(ValueError):
        scalar_translate(AsmParser().parse_string("vsetvli t0,zero,e8,m1,ta,ma\nvle8.v v31,(a0)"),
                         vlenb=vlenb, raw=True)


def test_scalar_cli_rejects_oversized_geometry():
    result = subprocess.run(
        [sys.executable, str(ROOT / "rvv_sbt.py"), "--vlenb", "512", "-c",
         "vsetvli t0,zero,e8,m1,ta,ma\nvle8.v v31,(a0)", "--raw"],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert not result.stdout.strip()


@pytest.mark.parametrize("command", [
    "vadd.vv v8,v16,v24,v0.t,junk",
    "vadd.vv v8,v16,v0.t,v24",
    "vadd.vv v8,v16,v24,junk",
    "vadd.vv v8,v16,v24,v0.t,v0.t",
    "vsetvli a0,a1,e32,m1,ta,ma,junk",
    "vsetivli a0,8,e32,m1,ta,ma,junk",
])
def test_scalar_extra_operands_do_not_disable_mask(command):
    assert_rejected(command, "scalar")


@pytest.mark.parametrize("command", [
    "vadd.vv v8,v16,v24", "vadd.vv v8,v16,v24,v0.t",
    "vsetvli a0,a1,e32,m1,ta,ma", "vsetivli a0,8,e32,m1,tu,mu",
    "vsetvl a0,a1,a2",
])
def test_scalar_supported_operand_counts_are_preserved(command):
    assert "fallback" not in translate(command, "scalar")


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("register", ["v\uff18", "v\u0668", "v\u00b2"])
def test_public_input_rejects_non_ascii_vector_registers(backend, register):
    assert_rejected(f"vadd.vv {register},v16,v24", backend)


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("template", [
    "vadd.vi v8,v16,{}", "vand.vi v8,v16,{}", "vsll.vi v8,v16,{}",
    "vmv.v.i v8,{}", "csrwi vstart,{}",
])
@pytest.mark.parametrize("literal", ["010", "0x8", "0b1000"])
def test_literal_radices_produce_the_same_instructions(backend, template, literal):
    actual = translate(template.format(literal), backend)
    expected = translate(template.format("8"), backend)
    assert "fallback" not in actual
    assert assembly_body(actual) == assembly_body(expected)


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("opcode,operator", [("vadd.vi", "+"), ("vand.vi", "&"), ("vsll.vi", "<<")])
def test_octal_arithmetic_execution_matches_source(tmp_path, riscv_tools, backend, opcode, operator):
    command = f"{opcode} v8,v16,010"
    if backend == "transition":
        check_reverse_state(
            tmp_path, riscv_tools, command,
            expected=("for(unsigned i=0;i<lengths[k];i++) "
                      f"((uint32_t*)(want+8*32))[i]=((uint32_t*)(want+16*32))[i] {operator} 8;"),
        )
    else:
        _compare(tmp_path, riscv_tools, command, backend=backend, lengths=[0, 1, 9, 32])


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("template", [
    "vadd.vi v8,v16,{}", "vsll.vi v8,v16,{}", "csrwi vstart,{}",
])
@pytest.mark.parametrize("literal", ["08", "1_0"])
def test_non_assembler_literals_are_rejected(backend, template, literal):
    assert_rejected(template.format(literal), backend)


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("csr", ["010", "8", "0x8", "0b1000"])
def test_numeric_csr_addresses_preserve_assembler_radix(backend, csr):
    actual = translate(f"csrwi {csr},1", backend)
    expected = translate("csrwi vstart,1", backend)
    assert assembly_body(actual) == assembly_body(expected)


@pytest.mark.parametrize("literal", ["-17", "16", "300", "-20", "32"])
def test_scalar_move_rejects_out_of_range_simm5(literal):
    assert_rejected(f"vmv.v.i v8,{literal}", "scalar")


@pytest.mark.parametrize("literal", ["-16", "15", "-020", "0xf"])
def test_scalar_move_simm5_limits_match_native(tmp_path, riscv_tools, literal):
    _compare(tmp_path, riscv_tools, f"vmv.v.i v8,{literal}", backend="scalar",
             lengths=[0, 1, 32])


def test_csr_octal_source_assembles_as_eight(tmp_path, riscv_tools):
    compiler, _ = riscv_tools
    objdump = shutil.which("riscv64-elf-objdump")
    if objdump is None:
        pytest.skip("riscv64-elf-objdump is not installed")
    source = tmp_path / "source.S"
    source.write_text(".text\ncsrwi vstart,010\n")
    build = subprocess.run([compiler, "-march=rv64gcv", "-c", str(source), "-o",
                            str(tmp_path / "source.o")], capture_output=True, text=True, timeout=30)
    assert build.returncode == 0, build.stderr
    disassembly = subprocess.run([objdump, "-d", str(tmp_path / "source.o")],
                                 capture_output=True, text=True, timeout=30)
    assert disassembly.returncode == 0, disassembly.stderr
    assert re.search(r"\bcsrwi\s+vstart,8\b", disassembly.stdout)


@pytest.mark.parametrize("literal", ["010", "8", "0x8", "0b1000"])
@pytest.mark.parametrize("backend", ["scalar", "forward", "transition"])
def test_csr_literal_execution_matches_source(tmp_path, riscv_tools, backend, literal):
    command = f"csrwi vstart,{literal}\ncsrr a0,vstart"
    if backend == "transition":
        check_reverse_state(tmp_path, riscv_tools, command,
                            expected="*(uint64_t*)(want+0x1000)=8;",
                            observed="observed[0]==8")
    else:
        run_forward_csr(tmp_path, riscv_tools, command, rd="a0", backend=backend)
        observed = bytes.fromhex((tmp_path / "translated.stdout").read_text().strip())
        assert int.from_bytes(observed[:8], "little") == 8
        assert int.from_bytes(observed[8:16], "little") == 8


@pytest.mark.parametrize("backend", ["scalar", "forward", "transition"])
def test_octal_csr_address_execution_matches_source(tmp_path, riscv_tools, backend):
    command = "csrwi 010,1\ncsrr a0,vstart"
    if backend == "transition":
        check_reverse_state(tmp_path, riscv_tools, command,
                            expected="*(uint64_t*)(want+0x1000)=1;",
                            observed="observed[0]==1")
    else:
        run_forward_csr(tmp_path, riscv_tools, command, rd="a0", backend=backend)
