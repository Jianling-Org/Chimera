# SPDX-License-Identifier: Apache-2.0
"""Forward warm edges retain cold reentry, stores and return dispatch."""

import re

import rvv_sbt_rvv as translator
from riscv.frontend.model import RVFunction, RVProgram
from riscv.frontend.parser import AsmParser


def test_forward_program_entries_and_store_invalidation():
    instructions = AsmParser().parse_string(
        "vsetvli zero, a0, e8, mf2, tu, mu\n"
        "vand.vi v3, v4, 15\nvsrl.vx v4, v3, a1\n"
        "sd a1, 0(a2)\nvand.vi v3, v4, 7\nret\n"
    )
    output = translator.translate_program(RVProgram([RVFunction("probe", 0, instructions)]))
    cold = re.findall(r"(?m)^branch_j_target_([0-9a-f]+):$", output)
    warm = re.findall(r"(?m)^chimera_rvv256_warm_([0-9a-f]+):$", output)
    assert cold == warm == [f"{i.address:x}" for i in instructions]
    labels = re.findall(r"(?m)^([A-Za-z_.$][A-Za-z0-9_.$]*):$", output)
    assert len(labels) == len(set(labels))
    hot_store = output.split("chimera_rvv256_warm_c:\n")[1].split("chimera_rvv256_warm_10:")[0]
    assert "j branch_j_target_10" in hot_store
    hot_data = output.split("chimera_rvv256_warm_4:\n")[1].split("chimera_rvv256_warm_8:")[0]
    assert "vstart_zero" not in hot_data
    cold_data = output.split("branch_j_target_4:\n")[1].split("branch_j_target_8:")[0]
    assert "vstart_zero" in cold_data
    assert output.count(".Lchimera_indirect_reject_14:") == 1


def test_forward_csr_write_invalidates_zero_start_invariant():
    instructions = AsmParser().parse_string(
        "vand.vi v3, v4, 15\ncsrwi vstart, 7\nvsrl.vx v4, v3, a1\nret\n"
    )
    output = translator.translate_function(RVFunction("probe", 0, instructions),
                                          init_vtype="sew=8,lmul=0.5,tu,mu")
    csr = output.split(".Lprobe_warm_4:\n")[1].split(".Lprobe_warm_8:")[0]
    assert "j .Lprobe_cold_8" in csr
