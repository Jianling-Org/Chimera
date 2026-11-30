# SPDX-License-Identifier: Apache-2.0
"""Compare scalar output with native RVV, including the full state and FCSR."""

import struct

import pytest

from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.analysis.model import parse_init_vtype
from riscv.extensions.rvv.runtime.layout import CSR_OFFSETS, STATE_TOTAL_SIZE, VREG_SIZE
from riscv.extensions.rvv.translation.contracts import UnsupportedInstructionError
from riscv.frontend.parser import AsmParser
from rvv_sbt import translate
from test_memory_review_regressions import _execute, _native, _translate, memory_riscv_tools


@pytest.mark.parametrize("source,sew,lmul", [
    ("vfmsac.vf v8, a0, v16", 32, 1),
    ("vfmsac.vf v8, ft0, v16", 16, 1),
    ("vfmsac.vf v0, ft0, v16, v0.t", 32, 1),
    ("vfredosum.vs v8, v9, v16", 32, 2),
    ("vcompress.vm v8, v8, v0", 8, 4),
    ("vcompress.vm v8, v16, v9", 8, 4),
    ("vcompress.vm v8, v16, v17", 8, 4),
    ("vcompress.vm v8, v16, a0", 8, 1),
    ("vcompress.vm v8, v16, v1, v0.t", 8, 1),
    ("vlseg4e32.v v25, (a0)", 32, 2),
    ("vlseg4e64.v v24, (a0)", 32, 2),
    ("vlseg8e32.v v25, (a0)", 32, 1),
    ("vlseg8e32.v v8, (a0)", 64, 0.125),
    ("vlseg8e64.v v0, (a0), v0.t", 64, 1),
    ("vfmv.s.f v8, a0", 32, 1),
    ("vfmv.s.f v8, ft0, v0.t", 32, 1),
    ("vfmul.vv v8, v16, v25", 32, 2),
    ("vfadd.vv v0, v16, v24, v0.t", 64, 1),
    ("vfmadd.vv v8, ft0, v16", 32, 1),
    ("vfneg.v v8, v16", 16, 1),
    ("vslideup.vi v8, v8, 0", 32, 1),
    ("vslideup.vi v8, v16, -1", 8, 1),
    ("vslideup.vi v8, v16, 32", 32, 1),
    ("vs1r.v v8, 1(t6)", 32, 1),
    ("vl1re32.v v8, (t6), v0.t", 32, 1),
    ("vl1re64.v a0, (t6)", 64, 1),
    ("vlm.v v8, (t6), v0.t", 32, 1),
])
def test_scalar_new_opcodes_reject_reserved_forms(source, sew, lmul):
    with pytest.raises(UnsupportedInstructionError):
        translate(AsmParser().parse_string(source), init_vtype=f"sew={sew},lmul={lmul}", raw=True)


_GUARD = 64
_SIZE = STATE_TOTAL_SIZE + 2 * _GUARD
_MASKS = (
    bytes(VREG_SIZE),
    bytes([0xFF]) * VREG_SIZE,
    (bytes(8) + bytes([0x81]) * 8) * (VREG_SIZE // 16),
    (b"\x01" + bytes(6) + b"\x80") * (VREG_SIZE // 8),
)

_CASES = [
    ("vfmsac.vf v0, f0, v31", 32, 1),
    ("vfmsac.vf v31, f0, v0", 64, 1),
    ("vfmsac.vf v5, f0, v9", 64, 0.125),
    ("vfmsac.vf v8, f0, v16, v0.t", 32, 8),
    ("vfmsac.vf v8, f0, v8, v0.t", 64, 8),
    ("vfredosum.vs v7, v16, v31", 32, 4),
    ("vfredosum.vs v9, v8, v9", 64, 4),
    ("vfredosum.vs v0, v8, v31, v0.t", 32, 8),
    ("vfredosum.vs v31, v8, v31, v0.t", 64, 8),
    ("vcompress.vm v8, v16, v31", 8, 8),
    ("vcompress.vm v4, v9, v31", 16, 0.5),
    ("vcompress.vm v0, v8, v31", 32, 2),
    ("vcompress.vm v24, v16, v0", 64, 4),
]
_CASES.extend(
    (f"vlseg{fields}e{eew}.v {vd}, (t6)" + (", v0.t" if masked else ""), sew, lmul)
    for fields, eew, vd, sew, lmul in (
        (4, 32, "v24", 64, 4),
        (4, 64, "v8", 32, 1),
        (4, 32, "v28", 64, 0.5),
        (8, 32, "v24", 64, 2),
        (8, 64, "v24", 64, 1),
        (8, 64, "v19", 32, 0.25),
    )
    for masked in (False, True)
)

_FLOAT_ELEMENTWISE = {
    "vfmul.vf", "vfmul.vv", "vfadd.vv", "vfmacc.vv", "vfmadd.vv", "vfneg.v",
}
_NEW_ARITHMETIC = [
    (f"{opcode} v8, v16, v24" + (", v0.t" if masked else ""), sew, lmul)
    for opcode in ("vfmul.vv", "vfadd.vv", "vfmadd.vv")
    for sew in (32, 64)
    for lmul in (1, 2, 4, 8)
    for masked in (False, True)
]
_NEW_ARITHMETIC.extend(
    (f"vslideup.vi v8, v16, {offset}" + (", v0.t" if masked else ""), sew, 8)
    for sew in (8, 16, 32, 64)
    for offset in (0, 1, 4, 31)
    for masked in (False, True)
)
_NEW_ARITHMETIC.extend([
    ("vfmv.s.f v31, f0", 32, 8), ("vfmv.s.f v31, f0", 64, 8),
    ("vfmul.vv v31, v31, v0", 32, 1),
    ("vfmadd.vv v8, v8, v16, v0.t", 32, 8),
    ("vfmadd.vv v8, v16, v8", 64, 8),
    ("vfneg.v v31, v0", 32, 1), ("vfneg.v v8, v8, v0.t", 64, 8),
    ("vfmul.vf v31, v16, f0, v0.t", 32, 1),
    ("vfmacc.vv v8, v16, v24, v0.t", 64, 4),
])
_NEW_MEMORY = [
    ("vs1r.v v31, 0(t6)", 8, 8, 64),
    ("vs1r.v v31, 0(t6)", 32, 4, 68),
    ("vs1r.v v8, (t6)", 64, 1, 65),
    ("vl1re32.v v31, 0(t6)", 64, 4, 68),
    ("vl1re32.v v7, (t6)", 8, 8, 64),
    ("vl1re64.v v31, 0(t6)", 32, 8, 64),
    ("vlm.v v0, 0(t6)", 8, 8, 65),
    ("vlm.v v31, (t6)", 64, 8, 64),
]


def _register_offset(name):
    return _GUARD + int(name[1:]) * VREG_SIZE


def _input_state(insn, sew, vl, vlmax, vtype, mask):
    state = bytearray((i * 37 + (i >> 4) * 11 + (i >> 8) * 17 + 13) & 255 for i in range(_SIZE))
    first_csr = min(CSR_OFFSETS.values())
    state[_GUARD + first_csr:_GUARD + STATE_TOTAL_SIZE] = bytes(STATE_TOTAL_SIZE - first_csr)
    for name, value in (("vl", vl), ("vtype", vtype), ("vlenb", VREG_SIZE)):
        struct.pack_into("<Q", state, _GUARD + CSR_OFFSETS[name], value)

    operands = insn.operands
    if insn.opcode in {"vfmsac.vf", "vfredosum.vs"}:
        one, large, infinity = {
            32: (0x3F800000, 0x4B800000, 0x7F800000),
            64: (0x3FF0000000000000, 0x4340000000000000, 0x7FF0000000000000),
        }[sew]
        sign = 1 << (sew - 1)
        pack = "<I" if sew == 32 else "<Q"
        size = sew // 8
        if insn.opcode == "vfmsac.vf":
            vs2 = operands[2]
            values = (one - 2, 0, infinity, infinity - 1, infinity | 1, sign, 1)
            for lane in range(vlmax):
                struct.pack_into(pack, state, _register_offset(vs2) + lane * size,
                                 values[lane % len(values)])
                if operands[0] != vs2:
                    struct.pack_into(pack, state, _register_offset(operands[0]) + lane * size, one)
        else:
            vs2, vs1 = operands[1:3]
            values = (large, sign | large, one, sign, 1, one - 2, infinity | 1)
            for lane in range(vlmax):
                struct.pack_into(pack, state, _register_offset(vs2) + lane * size,
                                 values[lane % len(values)])
            seed = (infinity | 1) if mask == _MASKS[0] else 0
            struct.pack_into(pack, state, _register_offset(vs1), seed)
    elif insn.opcode in _FLOAT_ELEMENTWISE and sew in (32, 64):
        size = sew // 8
        one, infinity = (
            (0x3F800000, 0x7F800000) if sew == 32 else (0x3FF0000000000000, 0x7FF0000000000000)
        )
        sign = 1 << (sew - 1)
        values = (one - 2, one + 1, sign | one, 0, sign, 1, infinity, infinity | 1)
        registers = dict.fromkeys(reg for reg in operands if reg.startswith("v") and reg[1:].isdigit())
        for index, reg in enumerate(registers):
            for lane in range(vlmax):
                struct.pack_into("<I" if size == 4 else "<Q", state,
                                 _register_offset(reg) + lane * size,
                                 values[(index + lane) % len(values)])

    if mask is not None:
        selector = operands[2] if insn.opcode == "vcompress.vm" else "v0"
        offset = _register_offset(selector)
        state[offset:offset + VREG_SIZE] = mask
    return state


_MAIN = r"""
#include <stdint.h>
uint8_t fixture[@SIZE@] __attribute__((aligned(128)));
uint8_t memory[1152] __attribute__((aligned(128)));
static uint8_t expected[sizeof(fixture)];
static uint8_t expected_memory[sizeof(memory)];
__asm__(".globl simulated_cpu_state\n.set simulated_cpu_state, fixture + 64\n");
extern const uint8_t inputs[];
@PROBES@
typedef void (*probe_fn)(uint64_t);
struct test { probe_fn native, scalar; unsigned rm; uint64_t fp; };
static const struct test cases[] = { @CASES@ };
static void put(char c) { *(volatile char *)0x10000000 = c; }
static void number(unsigned n) { if (n >= 10) number(n / 10); put('0' + n % 10); }
static int fail(char kind, unsigned row, unsigned detail) {
    put(kind); number(row); put(' '); number(detail); return 1;
}
static uint8_t memory_value(unsigned i) { return (i * 17 + (i >> 7) * 31) & 255; }
int main(void) {
    for (unsigned c = 0; c < sizeof(cases) / sizeof(*cases); c++) {
        const uint8_t *input = inputs + c * sizeof(fixture);
        unsigned flags, native_flags;
        for (unsigned i = 0; i < sizeof(memory); i++) memory[i] = memory_value(i);
        for (unsigned i = 0; i < sizeof(fixture); i++) fixture[i] = input[i];
        __asm__ volatile("csrw fcsr, %0" :: "r"((cases[c].rm << 5) | 8));
        cases[c].native(cases[c].fp);
        __asm__ volatile("csrr %0, fcsr" : "=r"(native_flags));
        for (unsigned i = 0; i < sizeof(fixture); i++) {
            expected[i] = fixture[i];
            fixture[i] = input[i];
        }
        for (unsigned i = 0; i < sizeof(memory); i++) {
            expected_memory[i] = memory[i];
            memory[i] = memory_value(i);
        }
        __asm__ volatile("csrw fcsr, %0" :: "r"((cases[c].rm << 5) | 8));
        cases[c].scalar(cases[c].fp);
        __asm__ volatile("csrr %0, fcsr" : "=r"(flags));
        if (flags != native_flags) return fail('R', c, flags);
        for (unsigned i = 0; i < sizeof(fixture); i++)
            if (fixture[i] != expected[i]) return fail('F', c, i);
        for (unsigned i = 0; i < sizeof(memory); i++)
            if (memory[i] != expected_memory[i]) return fail('M', c, i);
    }
    put('P');
    return 0;
}
"""


def test_scalar_extended_opcodes_match_native_rvv(tmp_path, memory_riscv_tools):
    inputs, probes, body, table, descriptions = bytearray(), [], [], [], []
    cases = [(*case, 64) for case in _CASES + _NEW_ARITHMETIC] + _NEW_MEMORY
    for n, (source, sew, lmul, memory_offset) in enumerate(cases):
        insn = AsmParser().parse_string(source)[0]
        setup = f"    la t6,memory+{memory_offset}\n    fmv.d.x ft0,a0\n"
        check = ("    fmv.x.d t0,ft0\n    bne t0,a0,trap\n"
                 f"    la t0,memory+{memory_offset}\n    bne t6,t0,trap\n    ret\n")
        state = StateTracker(vlenb=VREG_SIZE)
        state.apply_vtype_spec(parse_init_vtype(f"sew={sew},lmul={lmul},tu,mu"))
        vlmax = int(VREG_SIZE * 8 * lmul / sew)
        candidate = _translate(source, sew, lmul, "scalar").replace(".L_", f".L_case_{n}_")
        body.append(
            f".globl native_{n}, scalar_{n}\nnative_{n}:\n"
            + _native(source, "simulated_cpu_state", sew, lmul, setup) + check
            + f".option push\n.option arch, rv64gc\nscalar_{n}:\n"
            + setup + candidate + "\n" + check + ".option pop\n"
        )
        probes.append(f"extern void native_{n}(uint64_t), scalar_{n}(uint64_t);")
        masked = insn.opcode == "vcompress.vm" or source.endswith("v0.t")
        floating = insn.opcode in _FLOAT_ELEMENTWISE or insn.opcode in {"vfmsac.vf", "vfredosum.vs", "vfmv.s.f"}
        masks = _MASKS if masked else (None,)
        lengths = {0, 1, 2, 3, 4, 5, 7, 8, 9, 31, 63, 64, 65, vlmax - 1, vlmax}
        if insn.opcode == "vslideup.vi":
            offset = int(insn.operands[2])
            lengths.update((offset - 1, offset, offset + 1))
        lengths = sorted(length for length in lengths if 0 <= length <= vlmax)
        for vl in lengths:
            for mask in masks:
                for rm in (range(5) if floating and vl in (3, 5) else (0,)):
                    fp = 0xFFFFFFFF3F800001 if sew == 32 else 0x3FF0000000000001
                    if sew == 32 and rm == 4:
                        fp &= 0xFFFFFFFF  # Exercise an invalid NaN box as well.
                    inputs.extend(_input_state(insn, sew, vl, vlmax, state.vtype, mask))
                    table.append(f"{{ native_{n}, scalar_{n}, {rm}, 0x{fp:x}ULL }}")
                    descriptions.append(f"{source} e{sew}, LMUL={lmul}, VL={vl}, mask={masks.index(mask)}, frm={rm}")

    (tmp_path / "inputs.bin").write_bytes(inputs)
    (tmp_path / "cases.txt").write_text("\n".join(f"{i}: {case}" for i, case in enumerate(descriptions)))
    body.append('.pushsection .rodata\n.balign 128\n.globl inputs\ninputs:\n.incbin "../inputs.bin"\n.popsection')
    main = (_MAIN.replace("@SIZE@", str(_SIZE)).replace("@PROBES@", "\n".join(probes))
            .replace("@CASES@", ",\n".join(table)))
    _execute(tmp_path / "comparison", memory_riscv_tools, "\n".join(body), main, VREG_SIZE * 8)
