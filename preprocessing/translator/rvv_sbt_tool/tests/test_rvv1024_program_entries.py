# SPDX-License-Identifier: Apache-2.0
"""Entry selection must retain independent source-PC reentry semantics."""

import re

import pytest

import rvv_sbt_rvv1024 as translator
from riscv.frontend.model import RVFunction, RVProgram
from riscv.frontend.parser import AsmParser


@pytest.mark.parametrize("entrypoint", ("translate", "translate_function", "translate_program"))
def test_public_entrypoints_keep_independent_checks(entrypoint):
    instructions = AsmParser().parse_string("vand.vi v8, v16, 15\nvsrl.vx v8, v8, a1\nret\n")
    function = RVFunction("entry_case", 0, instructions)
    source = {
        "translate": instructions,
        "translate_function": function,
        "translate_program": RVProgram([function]),
    }[entrypoint]
    assembly = getattr(translator, entrypoint)(source, init_vtype="sew=8,lmul=0.5,tu,mu")
    assert len(re.findall(r"csrr\s+\w+, vlenb", assembly)) == 2
    assert len(re.findall(r"(?m)^\.L_rvv1024_profile_reject_\d+:$", assembly)) == 2
    assert assembly.count("# \u6e90 CSR.vstart\n") == 2



def test_program_mode_has_one_checked_entry_per_source_pc():
    instructions = AsmParser().parse_string("vsetvli zero, a0, e8, mf2, tu, mu\n"
                                           ".Lloop:\nvand.vi v8, v16, 15\n"
                                           "vsrl.vx v8, v8, a1\nbnez a2, .Lloop\n"
                                           "j .Ldone\naddi a1, a1, 1\n.Ldone:\nret\n")
    output = translator.translate_program(RVProgram([RVFunction("entry_case", 0, instructions)]))
    labels = re.findall(r"(?m)^([A-Za-z_.$][A-Za-z0-9_.$]*):$", output)
    assert len(labels) == len(set(labels))
    entries = re.findall(r"(?m)^branch_j_target_([0-9a-f]+):$", output)
    assert [int(address, 16) for address in entries] == [insn.address for insn in instructions]
    assert "entry_case_translated:\nbranch_j_target_0:\n" in output
    assert output.count(".Lchimera_indirect_reject_18:") == 1
    assert re.search(r"bnez\s+a2, branch_j_target_4\b", output)
    assert re.search(r"j\s+branch_j_target_18\b", output)
    for address in (0, 4, 8):
        match = re.search(
            rf"(?ms)^branch_j_target_{address:x}:\n(.*?)(?=^branch_j_target_[0-9a-f]+:|\Z)",
            output,
        )
        assert match is not None
        body = match[1]
        assert re.search(r"csrr\s+\w+, vlenb", body)
        assert "profile_reject" in body
        if address in (4, 8):
            assert "# \u6e90 CSR.vstart\n" in body
            assert "# \u6e90 CSR.vcsr" in body
