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



def test_program_mode_maps_cold_entries_and_preserves_return_dispatch():
    instructions = AsmParser().parse_string("vsetvli zero, a0, e8, mf2, tu, mu\n"
                                           ".Lloop:\nvand.vi v8, v16, 15\n"
                                           "vsrl.vx v8, v8, a1\nbnez a2, .Lloop\n"
                                           "j .Ldone\naddi a1, a1, 1\n.Ldone:\nret\n")
    program = RVProgram([RVFunction("entry_case", 0, instructions)])
    output = translator.translate_program(program)
    assert output == "".join(translator.translate_program(program, stream=True))
    labels = re.findall(r"(?m)^([A-Za-z_.$][A-Za-z0-9_.$]*):$", output)
    assert len(labels) == len(set(labels))
    entries = re.findall(r"(?m)^branch_j_target_([0-9a-f]+):$", output)
    assert [int(address, 16) for address in entries] == [insn.address for insn in instructions]
    assert "entry_case_translated:\n    j branch_j_target_0\n" in output
    warm = re.findall(r"(?m)^chimera_rvv1024_warm_([0-9a-f]+):$", output)
    assert warm == entries
    assert re.search(r"bnez\s+a2, chimera_rvv1024_warm_4\b", output)
    assert "j branch_j_target_18" in output.split("chimera_rvv1024_warm_18:\n")[1].split("branch_j_target_0:")[0]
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


def test_incoming_saved_frame_jump_retains_restoration_veneer():
    program = AsmParser().parse_string_program("""
0000000000001000 <caller>:
    1000: 0000006f j 2004 <callee+0x4>
0000000000002000 <callee>:
    2000: 00007057 vsetvli zero, a0, e8, mf2, tu, mu
    2004: 00000057 vand.vi v8, v16, 15
    2008: 00000057 vsrl.vx v8, v8, a1
    200c: 00008067 ret
""")
    output = translator.translate_program(program)
    assert "chimera_rvv1024_warm_2004:" not in output
    assert "ld      t0, 0(sp)" in output
    assert "addi    sp, sp, 16" in output
    assert "branch_j_target_2004:" in output


def test_program_fallthrough_keeps_single_entry():
    instructions = AsmParser().parse_string("vand.vi v8, v16, 15\nvsrl.vx v8, v8, a1\n")
    output = translator.translate_program(
        RVProgram([RVFunction("open_end", 0, instructions)]),
        init_vtype="sew=8,lmul=0.5,tu,mu",
    )
    assert "chimera_rvv1024_warm_" not in output
    assert "    ret" not in output
