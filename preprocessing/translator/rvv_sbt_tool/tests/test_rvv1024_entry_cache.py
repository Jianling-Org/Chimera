# SPDX-License-Identifier: Apache-2.0
"""Entry selection must retain independent source-PC reentry semantics."""

import re

import pytest

import rvv_sbt_rvv1024 as translator
from riscv.frontend.model import RVFunction
from riscv.frontend.parser import AsmParser


def emit(source, **kwargs):
    instructions = AsmParser().parse_string(source)
    function = RVFunction("entry_case", instructions[0].address, instructions)
    return translator.translate_function(function, init_vtype="sew=8,lmul=0.5,tu,mu", **kwargs)


def block(assembly, address, mode):
    pattern = rf"(?ms)^\.Lentry_case_{mode}_{address:x}:\n(.*?)(?=^\.Lentry_case_(?:warm|cold)_[0-9a-f]+:|\Z)"
    match = re.search(pattern, assembly)
    assert match is not None
    return match[1]


def test_external_entry_is_checked_and_every_pc_has_a_cold_entry():
    assembly = emit("vand.vi v8, v16, 15\nvsrl.vx v8, v8, a1\nret\n")
    assert re.search(r"entry_case:\n\s+j \.Lentry_case_cold_0", assembly)
    for address in (0, 4):
        cold, warm = block(assembly, address, "cold"), block(assembly, address, "warm")
        assert re.search(r"csrr\s+\w+, vlenb", cold)
        assert "profile_reject" in cold
        assert "vl8re8.v v16" in cold
        assert f"j .Lentry_case_warm_{address + 4:x}" in cold
        assert not re.search(r"csrr\s+\w+, vlenb", warm)
        assert "profile_reject" not in warm
        assert "vse8.v" in warm


@pytest.mark.parametrize("instruction", (
    "sd a1, 0(a0)", "fsd fa0, 0(a0)", "vse8.v v8, (a0)",
    "csrwi vcsr, 5", "mv tp, a1", "csrr tp, vl",
    "vsetvli tp, a1, e8, mf2, tu, mu", "vmv.x.s a1, v8",
))
def test_mutation_or_state_base_change_routes_back_through_full_checks(
    instruction,
):
    assembly = emit(f"vand.vi v8, v16, 15\n{instruction}\nvsrl.vx v8, v8, a1\nret\n")
    assert "j .Lentry_case_cold_8" in block(assembly, 4, "warm")
    assert "profile_reject" in block(assembly, 8, "cold")


@pytest.mark.parametrize("instruction", ("addi a1, a1, 1", "ld t6, 0(a0)",
                                         "csrr t6, vl", "vsetvli a1, a2, e8, mf2, tu, mu"))
def test_preserving_edges_keep_the_current_entry_mode(instruction):
    assembly = emit(f"vand.vi v8, v16, 15\n{instruction}\nvsrl.vx v8, v8, a1\nret\n")
    assert "j .Lentry_case_cold_8" not in block(assembly, 4, "warm")
    assert "j .Lentry_case_warm_8" not in block(assembly, 4, "cold")


def test_branches_select_the_same_mode_at_the_target():
    assembly = emit("vand.vi v8, v16, 15\n.Lloop:\nvsrl.vx v8, v8, a1\n"
                    "bnez a2, .Lloop\nret\n")
    for mode in ("cold", "warm"):
        assert f".Lentry_case_{mode}_4" in block(assembly, 8, mode)


@pytest.mark.parametrize("options", ({"raw": True}, {"state_base_mode": "helper"}))
def test_raw_and_helper_modes_keep_independent_entries(options):
    source = "vand.vi v8, v16, 15\nvsrl.vx v8, v8, a1\nret\n"
    assembly = emit(source, **options)
    assert "_warm_" not in assembly
    assert "_cold_" not in assembly
    assert "vl8re8.v v16" not in assembly
    assert len(re.findall(r"csrr\s+\w+, vlenb", assembly)) == 2


def test_functions_with_calls_keep_the_existing_backend():
    assembly = emit("vand.vi v8, v16, 15\ncall callee\nvsrl.vx v8, v8, a1\nret\n")
    assert "_warm_" not in assembly
