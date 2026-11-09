# SPDX-License-Identifier: Apache-2.0
"""Execute OCR regressions without requiring one particular agnostic choice."""

import re

import pytest

from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.backends.rvv256.backend import RVV256Dispatcher
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.frontend.parser import AsmParser
from test_review_arithmetic_execution import _compare
from test_rvv256_vstart import riscv_tools


_PROFILES = ["conservative", "wide"]


def _lower(command, sew, backend):
    insn = AsmParser().parse_string(command)[0]
    state = StateTracker(128)
    state.apply_init_vtype(f"sew={sew},lmul=1,tu,mu")
    dispatcher = RVV256Dispatcher(wide_lmul=backend == "wide")
    context = dispatcher.make_context(insn, state, SimulatedStateLayout())
    return dispatcher.lower(context, dispatcher.plan(context))


def _initialize_data(sew):
    value = {8: "1", 16: "1", 32: "0x3f800000", 64: "UINT64_C(0x3ff0000000000000)"}[sew]
    return (f"for(unsigned i=0;i<4096/{sew // 8};i++) ((uint{sew}_t*)state)[i]={value};"
            "for(unsigned i=8*128;i<9*128;i++) state[i]=0x11;")


@pytest.mark.parametrize("backend", _PROFILES)
@pytest.mark.parametrize("opcode,sew", [
    ("vfadd.vf", 32), ("vfadd.vf", 64),
    ("vfneg.v", 32), ("vfneg.v", 64),
    ("vor.vv", 8), ("vor.vv", 16), ("vor.vv", 32), ("vor.vv", 64),
])
@pytest.mark.parametrize("mask_kind", ["zero", "one", "first", "tail"])
def test_masked_tail_chunks(tmp_path, riscv_tools, backend, opcode, sew, mask_kind):
    chunk = 256 // sew
    active = {"zero": "0", "one": "1", "first": f"i<{chunk}", "tail": f"i>={chunk}"}[mask_kind]
    initialize = (_initialize_data(sew)
                  + "for(unsigned i=0;i<128;i++) state[i]=0;"
                  + f"for(unsigned i=0;i<1024;i++) if({active}) state[i/8]|=1u<<(i%8);")
    operands = {"vfadd.vf": "v8,v16,fa0", "vfneg.v": "v8,v16", "vor.vv": "v8,v16,v24"}[opcode]
    command = f"{opcode} {operands},v0.t"
    setup = ("li t0,0x3f800000\nfmv.w.x fa0,t0" if sew == 32
             else "li t0,0x3ff0000000000000\nfmv.d.x fa0,t0") if opcode == "vfadd.vf" else ""
    _compare(tmp_path, riscv_tools, command, sew=sew, backend=backend,
             initialize=initialize, setup=setup, vcsr=5,
             lengths=[0, 1, chunk - 1, chunk, chunk + 1, chunk + 3])
    assert "v0" in _lower(command, sew, backend).clobbered_vregs


@pytest.mark.parametrize("backend", _PROFILES)
@pytest.mark.parametrize("command", ["vfadd.vf v8,v16,fa0", "vfneg.v v8,v16", "vor.vv v8,v16,v24"])
def test_unmasked_tail_control(tmp_path, riscv_tools, backend, command):
    _compare(tmp_path, riscv_tools, command, backend=backend, initialize=_initialize_data(32),
             setup="li t0,0x3f800000\nfmv.w.x fa0,t0", lengths=[0, 1, 8, 11])


@pytest.mark.parametrize("backend", _PROFILES)
def test_masked_tail_does_not_raise_invalid(tmp_path, riscv_tools, backend):
    initialize = (_initialize_data(32) + "for(unsigned i=0;i<128;i++) state[i]=0;"
                  "((uint32_t*)(state+16*128))[0]=0x7f800001;"
                  "((uint32_t*)(state+16*128))[8]=0x7f800001;")
    _compare(tmp_path, riscv_tools, "vfadd.vf v8,v16,fa0,v0.t", backend=backend,
             initialize=initialize, setup="li t0,0x3f800000\nfmv.w.x fa0,t0", lengths=[1, 9])


@pytest.mark.parametrize("backend", _PROFILES)
@pytest.mark.parametrize("opcode", ["vredsum.vs", "vredor.vs", "vredmaxu.vs"])
@pytest.mark.parametrize("sew", [8, 16, 32, 64])
def test_integer_reduction_zero_vl(tmp_path, riscv_tools, backend, opcode, sew):
    _compare(tmp_path, riscv_tools, f"{opcode} v8,v16,v24", backend=backend, sew=sew,
             initialize=_initialize_data(sew), lengths=[0, 1, 3], vcsr=5)


@pytest.mark.parametrize("backend", _PROFILES)
@pytest.mark.parametrize("sew", [8, 16, 32])
@pytest.mark.parametrize("masked", [False, True])
def test_widening_reduction_zero_vl_and_masked_seed(tmp_path, riscv_tools, backend, sew, masked):
    initialize = _initialize_data(sew)
    if masked:
        initialize += "for(unsigned i=0;i<128;i++) state[i]=0;"
    command = "vwredsum.vs v8,v16,v24" + (",v0.t" if masked else "")
    _compare(tmp_path, riscv_tools, command, backend=backend, sew=sew,
             initialize=initialize, lengths=[0, 1, 3], vcsr=5)


@pytest.mark.parametrize("backend", _PROFILES)
@pytest.mark.parametrize("sew", [8, 16, 32])
@pytest.mark.parametrize("destination", ["v8", "v24"])
def test_narrowing_source_group(tmp_path, riscv_tools, backend, sew, destination):
    command = f"vncvt.x.x.w {destination},v16"
    chunk = 256 // (2 * sew)
    _compare(tmp_path, riscv_tools, command, backend=backend, sew=sew,
             lengths=[0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk + 1])
    result = _lower(command, sew, backend)
    instructions = "\n".join(result.assembly_lines)
    match = re.search(r"^\s*vncvt\.x\.x\.w v(\d+), v(\d+)", instructions, re.MULTILINE)
    assert match is not None
    destination_reg, source_reg = map(int, match.groups())
    assert source_reg % 2 == 0
    assert destination_reg != source_reg + 1
    assert {f"v{source_reg}", f"v{source_reg + 1}", f"v{destination_reg}"} <= result.clobbered_vregs


_MASK_CASES = [
    ("vmsne.vv v8,v16,v24", 1, (0, 1)),
    ("vmsne.vi v8,v16,1", 0, (0, 1)),
    ("vmseq.vx v8,v16,a0", 1, (1, 0)),
    ("vmsleu.vi v8,v16,3", 0, (1, 0)),
    ("vmsgtu.vi v8,v16,3", 0, (0, 1)),
    ("vmsgtu.vx v8,v16,a0", 3, (0, 1)),
    ("vmsle.vi v8,v16,3", 0, (1, 0)),
    ("vmsleu.vv v8,v16,v24", 3, (1, 0)),
    ("vmsltu.vv v8,v16,v24", 3, (1, 0)),
    ("vmsltu.vx v8,v16,a0", 3, (1, 0)),
    ("vmfgt.vf v8,v16,fa0", 0x40000000, (0, 1)),
    ("vmfle.vf v8,v16,fa0", 0x40000000, (1, 0)),
    ("vmfne.vf v8,v16,fa0", 0x3f800000, (0, 1)),
]


def _assert_mask_allowed(mask, old_byte, results, vl, vlmax):
    for index in range(len(mask) * 8):
        old = (old_byte >> (index % 8)) & 1
        actual = (mask[index // 8] >> (index % 8)) & 1
        if vl == 0:
            allowed = {old}
        elif index < vl:
            allowed = {results[index % len(results)]}
        else:
            allowed = {old, 1}
            if index < vlmax:
                allowed.add(results[index % len(results)])
        assert actual in allowed, (vl, index, actual, allowed)


@pytest.mark.parametrize("backend", _PROFILES)
@pytest.mark.parametrize("old_byte", [0, 255])
@pytest.mark.parametrize("command,scalar,results", _MASK_CASES)
def test_mask_tail_allowed_values(tmp_path, riscv_tools, backend, old_byte, command, scalar, results):
    floating = command.startswith("vmf")
    lhs = "(i%2 ? 0x40800000 : 0x3f800000)" if floating else "(i%2 ? 4 : 1)"
    initialize = (f"for(unsigned i=0;i<32;i++) ((uint32_t*)(state+16*128))[i]={lhs};"
                  f"for(unsigned i=0;i<32;i++) ((uint32_t*)(state+24*128))[i]={scalar};"
                  f"for(unsigned i=8*128;i<9*128;i++) state[i]={old_byte};")
    setup = f"li a0,{scalar}\nfmv.w.x fa0,a0"
    lengths = [0, 1, 3, 7, 8, 9]
    try:
        _compare(tmp_path, riscv_tools, command, backend=backend,
                 initialize=initialize, setup=setup, lengths=lengths, vcsr=5)
    except AssertionError as error:
        # Only the final exact comparison is replaced by the ISA set oracle.
        # Build/trap/output-shape failures must still fail this test.
        assert not error.args, error
    snapshots = []
    for name in ("native", "translated"):
        lines = (tmp_path / f"{name}.stdout").read_text().splitlines()
        assert len(lines) == 4 * len(lengths)
        snapshots.append([bytes.fromhex(line) for line in lines])
    start, end = 64 + 8 * 128, 64 + 9 * 128
    for case, vl in enumerate(lengths):
        native, translated = (output[case * 4:case * 4 + 4] for output in snapshots)
        assert len(native[0]) == len(translated[0]) == 64 + 4096
        assert native[0][:start] == translated[0][:start]
        assert native[0][end:] == translated[0][end:]
        assert native[1:] == translated[1:]
        for output in (native, translated):
            _assert_mask_allowed(output[0][start:end], old_byte, results, vl, 32)


def test_mask_oracle_distinguishes_legal_choices_and_zero_vl():
    _assert_mask_allowed(bytes([0x0b]), 0, (1, 1, 1, 0, 1, 0, 1, 0), 1, 8)
    with pytest.raises(AssertionError):
        _assert_mask_allowed(bytes([1]), 0, (0,), 0, 8)
    with pytest.raises(AssertionError):
        _assert_mask_allowed(bytes([7]), 255, (1,), 3, 8)
    _assert_mask_allowed(bytes([0]), 255, (0,), 3, 8)
