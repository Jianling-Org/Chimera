# SPDX-License-Identifier: Apache-2.0
import re
from fractions import Fraction

import pytest

from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.backends.rvv1024_transition.handlers.config import _build_vsetvli_lines
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.frontend.parser import AsmParser
from rvv_sbt_rvv1024 import translate
from single_entry_model import execute


def legal_vlmax(vtype):
    if vtype & ~0xff or ((vtype >> 3) & 7) > 3 or (vtype & 7) == 4:
        return None
    exponent = (vtype & 7) - (8 if vtype & 4 else 0)
    return Fraction(256, 8 << ((vtype >> 3) & 7)) * Fraction(2) ** exponent


@pytest.mark.parametrize("sew,lmul,token,mask_policy,expected_vtype,initial", [
    (sew, lmul, token, "mu", expected_vtype, initial)
    for sew, lmul, token, expected_vtype in (
        (8, 1, "m1", 0x40), (16, 1, "m1", 0x48), (32, 1, "m1", 0x50),
        (64, 1, "m1", 0x58), (8, 0.125, "mf8", 0x45), (64, 8, "m8", 0x5b),
    )
    for initial in ((8, 0.5), (16, 1), (64, 1))
] + [
    (sew, lmul, token, "ma", 0xc0 | sew_bits | lmul_bits, (16, 1))
    for sew, sew_bits in ((8, 0), (16, 8), (32, 16), (64, 24))
    for lmul, token, lmul_bits in (
        (0.125, "mf8", 5), (0.25, "mf4", 6), (0.5, "mf2", 7),
        (1, "m1", 0), (2, "m2", 1), (4, "m4", 2), (8, "m8", 3),
    )
])
def test_cold_xor_configuration_checks_all_vtypes_and_preserves_complete_csr_page(sew, lmul, token, mask_policy, expected_vtype, initial):
    instruction = AsmParser().parse_string(f"vsetvli zero,zero,e{sew},{token},ta,{mask_policy}")[0]
    state = StateTracker(vlenb=32)
    state.sew, state.lmul = initial
    context = RVV1024Dispatcher().make_context(instruction, state, SimulatedStateLayout(vlenb=32))
    lines = _build_vsetvli_lines(context)
    base = 0x80000
    target_vlmax = Fraction(256, sew) * Fraction(lmul)
    for old_vtype in (
        *range(4096),
        *(high | low for high in (1 << 32, 1 << 63) for low in range(256)),
        *(1 << bit for bit in range(12, 64)),
        (1 << 64) - 1,
    ):
        memory = {base + 0x1000 + offset: 0x12345678 + offset for offset in range(0, 64, 8)}
        memory[base + 0x1028] = old_vtype
        trapped, registers, after, _ = execute(lines, {"t6": base}, memory)
        accepted = legal_vlmax(old_vtype) == target_vlmax
        assert trapped is not accepted, (sew, token, old_vtype)
        expected = dict(memory)
        if accepted:
            expected[base + 0x1000] = 0
            expected[base + 0x1028] = expected_vtype
        assert after == expected, (sew, token, old_vtype)
        assert registers["t6"] == base


def test_cold_config_keeps_full_guard_and_removes_only_the_final_page_rebuild():
    output = translate(AsmParser().parse_string("vsetvli zero,zero,e16,m1,ta,ma"),
                       init_vtype="sew=8,lmul=0.5", raw=True)
    assert len(re.findall(r"(?m)^\s*li\s+\w+,\s*0x1000", output)) == 2
    assert re.search(r"csrr\s+\w+,\s*vlenb", output)
    assert "profile_reject" in output
    assert sorted(re.findall(r"(?m)^\s*sd\s+(\w+),\s*\d+\(sp\)$", output)) == ["t0", "t1", "t6"]
    success = re.search(r"(?m)^\.L_rvv1024_profile_ok_\d+:$", output)
    comparison = re.search(r"andi\s+t0,\s*t0,\s*-193", output)
    assert success and comparison and success.end() < comparison.start()
    assert "csrw" not in output
    assert not re.search(r"(?m)^\s*vset", output)
