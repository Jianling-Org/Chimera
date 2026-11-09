# SPDX-License-Identifier: Apache-2.0
import re

import pytest

from riscv.extensions.rvv.backends.rvv1024_transition.state_view import emit_profile_guard
from riscv.frontend.parser import AsmParser
from rvv_sbt_rvv1024 import translate
from single_entry_model import execute


@pytest.mark.parametrize("require_zero", (False, True))
@pytest.mark.parametrize("source_vlenb", (0, 31, 32, 33, 128))
@pytest.mark.parametrize("hardware_vlenb", (32, 127, 128, 129))
@pytest.mark.parametrize("source_vstart", (0, 1, 16, (1 << 64) - 1))
def test_reordered_guard_preserves_acceptance_and_reject_state(
    require_zero, source_vlenb, hardware_vlenb, source_vstart,
):
    lines = []
    emit_profile_guard(lines, "t0", "t0", "t0", "t1", ".Lreject",
                       require_zero_vstart=require_zero, success_label=".Lbody")
    base = 0x40000
    memory = {base + 0x1000: source_vstart, base + 0x1030: source_vlenb}
    csrs = {"vlenb": hardware_vlenb, "vcsr": 7, "vstart": 19, "vtype": 1 << 63}
    trapped, registers, after_memory, after_csrs = execute(lines, {"t6": base}, memory, csrs)
    expected = source_vlenb == 32 and hardware_vlenb == 128 and (not require_zero or source_vstart == 0)
    assert trapped is not expected
    assert registers["t6"] == base
    assert after_memory == memory
    assert after_csrs == csrs


@pytest.mark.parametrize("command,shape", (
    ("vand.vi v8,v16,15", "sew=8,lmul=0.5"),
    ("vmacc.vx v8,t6,v16", "sew=16,lmul=1"),
    ("vle8.v v8,(sp)", "sew=8,lmul=0.5"),
    ("vnclip.wi v8,v16,1", "sew=16,lmul=1"),
    ("vsetvli zero,zero,e16,m1,ta,ma", "sew=8,lmul=0.5"),
    ("csrr t6,vl", "sew=8,lmul=0.5"),
))
def test_reordered_guard_has_no_normal_exit_jump_and_restores_guest_gprs(command, shape):
    output = translate(AsmParser().parse_string(command), init_vtype=shape, raw=True)
    assert not re.search(r"(?m)^\s*j\s+\.L_rvv1024_profile_ok_", output)
    reject = re.search(r"(?m)^\.L_rvv1024_profile_reject_\d+:\n\s*ebreak", output)
    success = re.search(r"(?m)^\.L_rvv1024_profile_ok_\d+:$", output)
    assert reject and success and reject.start() < success.start()
    assert "csrw" not in output[:reject.start()]
    saves = re.findall(r"(?m)^\s*sd\s+(\w+),\s*(\d+)\(sp\)$", output)
    restores = re.findall(r"(?m)^\s*ld\s+(\w+),\s*(\d+)\(sp\)$", output)
    for saved in saves:
        if command != "csrr t6,vl" or saved[0] != "t6":
            assert saved in restores
