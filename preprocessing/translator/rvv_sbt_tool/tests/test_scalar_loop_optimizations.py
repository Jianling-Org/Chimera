# SPDX-License-Identifier: Apache-2.0
"""Compare optimized scalar loops with native RVV, including floating edge cases."""

import pytest

from riscv.frontend.parser import AsmParser
from test_review_arithmetic_execution import _compare, _translated
from test_rvv256_vstart import riscv_tools


@pytest.mark.parametrize("command", [
    "vfmacc.vv v8,v16,v24", "vfmacc.vv v8,v8,v16", "vfmul.vf v8,v8,ft0",
])
@pytest.mark.parametrize("sew", [32, 64])
@pytest.mark.parametrize("rounding", range(5))
@pytest.mark.parametrize("mask", [None, 0, 0xAA])
def test_scalar_float_pointer_loops_match_native(tmp_path, riscv_tools, command, sew, rounding, mask):
    values = (
        [0, 0x80000000, 1, 0x007FFFFF, 0x00800000, 0x3F800001, 0xBF800001,
         0x7F7FFFFF, 0xFF7FFFFF, 0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001]
        if sew == 32 else
        [0, 0x8000000000000000, 1, 0x000FFFFFFFFFFFFF, 0x0010000000000000,
         0x3FF0000000000001, 0xBFF0000000000001, 0x7FEFFFFFFFFFFFFF,
         0xFFEFFFFFFFFFFFFF, 0x7FF0000000000000, 0xFFF0000000000000,
         0x7FF8000000000001, 0x7FF0000000000001]
    )
    initialize = (
        f"const uint{sew}_t values[] = {{" + ",".join(f"UINT{sew}_C({v})" for v in values) + "};"
        f"for (unsigned reg=8; reg<=24; reg+=8) for (unsigned i=0;i<256/{sew//8};i++)"
        f"((uint{sew}_t *)(state+reg*128))[i]=values[(i+reg)%13];"
    )
    if mask is not None:
        command += ",v0.t"
        initialize += f"for (unsigned i=0;i<128;i++) state[i]={mask};"
    scalar = 0x3F800001 if sew == 32 else 0x3FF0000000000001
    setup = f"csrwi frm,{rounding}\ncsrwi fflags,8\nli t0,{scalar}\nfmv.{'w' if sew==32 else 'd'}.x ft0,t0"
    lowered = _translated(command, sew, 2, "scalar")
    assert not any(insn.opcode.startswith('v') for insn in AsmParser().parse_string(lowered))
    _compare(tmp_path, riscv_tools, command, sew=sew, lmul=2, backend="scalar",
             initialize=initialize, setup=setup, lengths=[0, 1, 3, 4, 7, 8, 9, 256//(sew//8)])
