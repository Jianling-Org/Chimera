# SPDX-License-Identifier: Apache-2.0
"""Native RVV differential checks for the scalar corpus instruction forms."""

from itertools import product
from random import Random
import re
import struct

import pytest

from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.analysis.model import parse_init_vtype
from riscv.extensions.rvv.backends.scalar.backend import ScalarDispatcher
from riscv.extensions.rvv.runtime.layout import CSR_OFFSETS, VREG_SIZE
from riscv.extensions.rvv.translation.contracts import MaskPolicy, UnsupportedInstructionError
from riscv.frontend.parser import AsmParser
from rvv_sbt import translate
from test_memory_review_regressions import _execute, _native, _translate, memory_riscv_tools
from test_scalar_extended_opcodes import _GUARD, _MASKS, _SIZE, _input_state


_OPCODES = """
vse8.v vnclipu.wi vmax.vx vwaddu.vv vwmaccu.vx vwmaccsu.vx vaaddu.vv
vslide1up.vx vmv.v.v vnclip.wi vse16.v vwadd.vv vwmacc.vx vmand.mm vmv.x.s
vnsrl.wi vfsub.vv vmul.vx vsub.vv vwaddu.wv vwsubu.vv vmax.vv vmslt.vx vmsne.vi
vluxei8.v vlse16.v vwcvtu.x.x.v vfmsac.vv vmsgtu.vv vand.vv vnclipu.wx
vssseg2e8.v vlsseg4e8.v vzext.vf4 vssubu.vx vsaddu.vx vsra.vi vssra.vi
vmin.vv vnsra.wi vmsgt.vi vneg.v vwsub.wv vwadd.wv vwmulu.vx vslide1down.vx
vsseg4e32.v vmul.vv vfncvt.f.f.w vrem.vx vluxei64.v vredsum.vs vwmul.vx
vwmul.vv vmfle.vf vcpop.m vmerge.vxm vmfgt.vf vmerge.vvm vfabs.v vlsseg6e8.v
vssseg4e8.v vssseg6e8.v vlsseg8e8.v vlse8.v vlseg8e16.v vlseg4e16.v vmmv.m
vmandn.mm vs8r.v vl8re32.v vsseg4e64.v vfmadd.vf vfwadd.wv vfwredosum.vs
vand.vx vfsub.vf vfwredusum.vs vfadd.vf vfdiv.vv vfcvt.x.f.v vfredmin.vs
vl1re16.v vfmin.vv vwredsum.vs vslidedown.vi vfmax.vv vfredmax.vs
vluxei16.v vluxei32.v vmsltu.vv
vlseg4e8.v vmacc.vv vsseg3e8.v
""".split()

_FIXED = {"vnclipu.wi", "vnclip.wi", "vnclipu.wx", "vssra.vi", "vaaddu.vv", "vsaddu.vx", "vssubu.vx"}
_GUEST_BYTES = 3072
_BASE = 1024


def _cases():
    registry = ScalarDispatcher().registry
    for opcode in _OPCODES:
        spec = registry.require(opcode)
        roles = {
            "rd": "a4", "base": "0(t6)", "rs1": "a2", "byte-stride": "a2",
            "fp-rs1": "f0", "simm5": "-1", "uimm5": "5", "v0-mask": "v0",
        }
        if opcode == "vslidedown.vi":
            roles["uimm5"] = "31"
        for role in spec.operand_order:
            if role not in roles:
                roles[role] = "v8" if "vd" in role or "vs3" in role else ("v16" if "vs2" in role else "v24")
        operands = ", ".join(roles[role] for role in spec.operand_order)
        segment = re.search(r"seg([2-8])e(8|16|32|64)", opcode)
        for sew in sorted(spec.supported_sews or {32, 64}):
            if opcode == "vfwadd.wv" and sew == 16:
                continue  # The dedicated half-precision fixture enables Zvfh.
            if segment and int(segment[1]) * int(segment[2]) > 8 * sew:
                continue
            yield f"{opcode} {operands}", sew, 1
            if spec.mask_policy is MaskPolicy.V0_ONLY:
                yield f"{opcode} {operands}, v0.t", sew, 1
    yield from (
        ("vmslt.vx v0, v0, a2", 8, 8),
        ("vmfle.vf v0, v8, f0, v0.t", 32, 8),
        ("vmfgt.vf v8, v8, f0", 64, 4),
        ("vmandn.mm v16, v16, v24", 8, 8),
        ("vcpop.m a4, v0, v0.t", 8, 8),
        ("vwmaccsu.vx v8, a2, v16, v0.t", 16, 4),
        ("vwaddu.vv v8, v12, v16, v0.t", 16, 4),
        ("vnclipu.wx v8, v8, a2, v0.t", 32, 4),
        ("vnsra.wi v8, v8, 31", 32, 4),
        ("vaaddu.vv v8, v16, v24, v0.t", 64, 8),
        ("vluxei64.v v8, 0(t6), v8", 32, 4),
        ("vslide1down.vx v8, v8, a2, v0.t", 16, 4),
        ("vslidedown.vi v8, v8, 31", 32, 4),
        ("vfmsac.vv v8, v8, v24, v0.t", 32, 8),
        ("vfwadd.wv v8, v8, v16", 32, 4),
        ("vfncvt.f.f.w v8, v8, v0.t", 32, 4),
        ("vmacc.vv v8, v8, v16, v0.t", 32, 2),
        ("vlseg4e8.v v8, (t6), v0.t", 8, 2),
        ("vsseg3e8.v v10, (t6), v0.t", 8, 0.5),
    )


_FP16_AND_SEGMENT_CASES = tuple(
    (source + (", v0.t" if masked else ""), sew, lmul)
    for source, sew, lmul in (
        ("vfmul.vv v8, v16, v24", 16, 1),
        ("vfmul.vv v8, v8, v16", 16, 8),
        ("vfmul.vv v8, v16, v16", 16, 2),
        ("vfwadd.wv v8, v16, v24", 16, 1),
        ("vfwadd.wv v8, v8, v16", 16, 4),
        ("vfwadd.wv v31, v30, v29", 16, 0.25),
        ("vlseg3e8.v v8, 0(t6)", 8, 1),
        ("vlseg3e8.v v8, (t6)", 8, 2),
        ("vlseg3e8.v v29, (t6)", 32, 1),
        ("vloxseg3ei16.v v8, 0(t6), v16", 8, 2),
        ("vloxseg3ei16.v v8, (t6), v16", 16, 1),
        ("vloxseg3ei16.v v8, (t6), v16", 32, 2),
        ("vloxseg3ei16.v v29, (t6), v16", 64, 0.5),
    )
    for masked in (False, True)
) + (("vfmul.vv v31, v0, v31", 16, 0.25),)

_HALF_PRODUCTS = (
    (0x7d00, 0x3c00), (0x7c00, 0), (0xfc00, 0x4000), (0xfe00, 0x3c00),
    (0x0400, 0x3bff), (0x0400, 0x3bfe), (0x03ff, 0x3c01), (0x83ff, 0x3c01),
    (0x0001, 0x3800), (0x8001, 0x3800), (0x7bff, 0x3c01), (0xfbff, 0x3c01),
    (0x0000, 0xbc00), (0x8000, 0xbc00), (0x3c01, 0x3c01), (0x3bff, 0x3bff),
)


def _case_state(insn, sew, vl, vlmax, vtype, mask, vxrm, sticky):
    data = _input_state(insn, sew, vl, vlmax, vtype, mask)
    for name, value in (("vxrm", vxrm), ("vxsat", sticky), ("vcsr", (vxrm << 1) | sticky)):
        struct.pack_into("<Q", data, _GUARD + CSR_OFFSETS[name], value)

    def write(reg, lane, width, value):
        start = _GUARD + int(reg[1:]) * VREG_SIZE + lane * width
        data[start:start + width] = value.to_bytes(width, "little")

    if insn.opcode.startswith(("vluxei", "vloxseg")):
        width = int(insn.opcode.rsplit("ei", 1)[1].removesuffix(".v")) // 8
        for lane in range(vlmax):
            write(insn.operands[2], lane, width, (lane * 19 * (sew // 8) + 128) % 256)
    elif sew == 16 and insn.opcode == "vfmul.vv":
        rng = Random(317 + vl)
        for lane in range(vlmax):
            if lane < len(_HALF_PRODUCTS):
                lhs, rhs = _HALF_PRODUCTS[lane]
            else:
                lhs, rhs = (rng.randrange(1 << 16) for _ in range(2))
            write(insn.operands[1], lane, 2, lhs)
            write(insn.operands[2], lane, 2, rhs)
    elif sew == 16 and insn.opcode == "vfwadd.wv":
        wide_values = (0x3f800000, 0xbf800000, 0x80000000, 0, 1, 0x7f800000, 0xff800000, 0x7f800001)
        for lane in range(vlmax):
            write(insn.operands[1], lane, 4, wide_values[lane % len(wide_values)])
            write(insn.operands[2], lane, 2, _HALF_PRODUCTS[lane % len(_HALF_PRODUCTS)][0])
    elif insn.opcode in {"vfwredosum.vs", "vfwredusum.vs"}:
        # Exact operands make ordered and unordered widening sums comparable.
        for lane in range(vlmax):
            write(insn.operands[1], lane, 4, 0x3f800000)
        write(insn.operands[2], 0, 8, 0x3ff0000000000000)
    elif insn.opcode == "vaaddu.vv":
        width = sew // 8
        top = (1 << sew) - 1
        for lane in range(min(8, vlmax)):
            write(insn.operands[1], lane, width, top - lane)
            write(insn.operands[2], lane, width, top - (lane % 3))
    return data


def _native_state_tail():
    c = CSR_OFFSETS
    return (
        f"    lla t0,simulated_cpu_state\n    li t1,{c['vstart']}\n    add t0,t0,t1\n"
        + "".join(
            f"    csrr t1,{name}\n    sd t1,{c[name] - c['vstart']}(t0)\n"
            for name in ("vl", "vtype", "vcsr", "vxrm", "vxsat", "vstart")
        )
    )


def _fixture(scalar_translate, cases=None):
    native, scalar, probes, rows, descriptions, inputs = [], [], [], [], [], bytearray()
    parser = AsmParser()
    for index, (source, sew, lmul) in enumerate(_cases() if cases is None else cases):
        insn = parser.parse_string(source)[0]
        opcode = insn.opcode
        init = f"sew={sew},lmul={lmul},tu,mu"
        state = StateTracker(vlenb=VREG_SIZE)
        state.apply_vtype_spec(parse_init_vtype(init))
        vlmax = state.get_vlmax()
        offset = _BASE + (1 if opcode in {"vs8r.v", "vse8.v"} else (2 if opcode == "vl1re16.v" else 0))
        setup = f"    lla t6,memory\n    addi t6,t6,{offset}\n    fmv.d.x ft0,a0\n    mv a2,a1\n"
        csr_setup = (
            f"    lla t3,simulated_cpu_state\n    li t4,{CSR_OFFSETS['vcsr']}\n    add t3,t3,t4\n"
            "    ld t3,0(t3)\n    csrw vcsr,t3\n"
        )
        output = "mv a0,a4" if opcode in {"vcpop.m", "vmv.x.s"} else "li a0,0"
        check = (
            f"    lla t0,memory\n    addi t0,t0,{offset}\n    bne t6,t0,trap\n"
            "    fmv.x.d t0,ft0\n    bne t0,a0,trap\n"
            f"    {output}\n    ret\n"
        )
        name = f"probe_{index}"
        native.append((name, _native(source, "simulated_cpu_state", sew, lmul, setup + csr_setup)
                       + _native_state_tail() + check))
        candidate = scalar_translate(source, sew, lmul).replace(".L_", f".L_case_{index}_")
        scalar.append((name, setup + candidate + "\n" + check))
        probes.append(name)
        masks = (_MASKS[0], _MASKS[1], _MASKS[2]) if source.endswith("v0.t") else (None,)
        lengths = sorted({0, 1, 7, 8, 9, 63, 64, 65, vlmax - 1, vlmax} & set(range(vlmax + 1)))
        for vl, mask in product(lengths, masks):
            modes = range(4) if opcode in _FIXED and vl in {7, 9, vlmax} else (0,)
            for vxrm in modes:
                fp = 0xFFFFFFFF3F800001 if sew == 32 else 0x3FF0000000000001
                if sew == 32 and vl == 7:
                    fp &= 0xffffffff
                integer = 0xfffffffffffffffb
                if opcode.startswith(("vlse", "vlsseg", "vssseg")):
                    integer = (-12 if vl == 7 else 12) & ((1 << 64) - 1)
                elif opcode == "vnclipu.wx":
                    integer = (0, 1, 33, 63)[vxrm]
                elif opcode in {"vsaddu.vx", "vssubu.vx", "vmax.vx"} and vl == 1:
                    integer = 0
                frm = vxrm if opcode in _FIXED else vl % 5
                frm_modes = range(5) if sew == 16 and opcode in {"vfmul.vv", "vfwadd.wv"} else (frm,)
                data = _case_state(insn, sew, vl, vlmax, state.vtype, mask, vxrm, vl % 2)
                for rounding in frm_modes:
                    inputs.extend(data)
                    rows.append((name, rounding, fp, integer))
                    descriptions.append(
                        f"{source} e{sew} m{lmul} VL={vl} vxrm={vxrm} frm={rounding} mask={masks.index(mask)}"
                    )
    return native, scalar, probes, rows, descriptions, inputs


_COMPARE = r"""
#include <stdint.h>
uint8_t fixture[@SIZE@] __attribute__((aligned(128)));
uint8_t memory[@GUEST_BYTES@] __attribute__((aligned(128)));
static uint8_t expected[sizeof(fixture)], expected_memory[sizeof(memory)];
__asm__(".globl simulated_cpu_state\n.set simulated_cpu_state, fixture + 64\n");
extern const uint8_t inputs[];
typedef uint64_t (*probe_fn)(uint64_t, uint64_t);
@PROBES@
struct test { probe_fn native, scalar; unsigned frm; uint64_t fp, integer; };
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
        __asm__ volatile("csrw fcsr, %0" :: "r"((cases[c].frm << 5) | 8));
        uint64_t scalar_result = cases[c].native(cases[c].fp, cases[c].integer);
        __asm__ volatile("csrr %0, fcsr" : "=r"(native_flags));
        for (unsigned i = 0; i < sizeof(fixture); i++) {
            expected[i] = fixture[i];
            fixture[i] = input[i];
        }
        for (unsigned i = 0; i < sizeof(memory); i++) {
            expected_memory[i] = memory[i];
            memory[i] = memory_value(i);
        }
        __asm__ volatile("csrw fcsr, %0" :: "r"((cases[c].frm << 5) | 8));
        uint64_t control = cases[c].scalar(cases[c].fp, cases[c].integer);
        __asm__ volatile("csrr %0, fcsr" : "=r"(flags));
        if (flags != native_flags) return fail('R', c, flags);
        if (control != scalar_result) return fail('X', c, (unsigned)control);
        for (unsigned i = 0; i < sizeof(fixture); i++)
            if (fixture[i] != expected[i]) return fail('F', c, i);
        for (unsigned i = 0; i < sizeof(memory); i++)
            if (memory[i] != expected_memory[i]) return fail('M', c, i);
    }
    put('P');
    return 0;
}
"""


def _check_fixture(tmp_path, tools, cases=None, **execute_options):
    native, scalar, probes, rows, descriptions, inputs = _fixture(
        lambda source, sew, lmul: _translate(source, sew, lmul, "scalar"), cases
    )
    decls = [f"extern uint64_t native_{name}(uint64_t,uint64_t), scalar_{name}(uint64_t,uint64_t);" for name in probes]
    table = [f"{{ native_{name}, scalar_{name}, {frm}, 0x{fp:x}ULL, 0x{integer:x}ULL }}"
             for name, frm, fp, integer in rows]
    asm = [f".globl native_{name}\nnative_{name}:\n{body}" for name, body in native]
    asm.extend([".option push\n.option arch,rv64gc",
                *(f".globl scalar_{name}\nscalar_{name}:\n{body}" for name, body in scalar), ".option pop"])
    asm.append('.pushsection .rodata\n.balign 128\n.globl inputs\ninputs:\n.incbin "../inputs.bin"\n.popsection')
    (tmp_path / "inputs.bin").write_bytes(inputs)
    (tmp_path / "cases.txt").write_text("\n".join(f"{i} {case}" for i, case in enumerate(descriptions)))
    main = (_COMPARE.replace("@SIZE@", str(_SIZE)).replace("@GUEST_BYTES@", str(_GUEST_BYTES))
            .replace("@PROBES@", "\n".join(decls)).replace("@CASES@", ",\n".join(table)))
    _execute(tmp_path / "comparison", tools, "\n".join(asm), main, VREG_SIZE * 8, **execute_options)


def test_scalar_corpus_opcodes_match_native_rvv(tmp_path, memory_riscv_tools):
    _check_fixture(tmp_path, memory_riscv_tools)


def test_scalar_half_and_three_field_forms_match_native_rvv(tmp_path, memory_riscv_tools):
    _check_fixture(
        tmp_path, memory_riscv_tools, _FP16_AND_SEGMENT_CASES,
        march="rv64gcv_zfh_zvfh", cpu_extensions=",zfh=true,zvfh=true",
    )


@pytest.mark.parametrize("source", [
    "vmerge.vxm v8,v16,a2,v1", "vmerge.vxm v8,v0,a2,v0",
    "vslide1up.vx v8,v8,a2", "vs8r.v v7,0(t6)",
    "vwaddu.vv v8,v8,v24", "vwmaccsu.vx v8,a2,v9", "vlsseg8e8.v v28,0(t6),a2",
    "vlseg3e8.v v30,0(t6)", "vloxseg3ei16.v v8,0(t6),v10",
])
def test_scalar_corpus_rejects_reserved_operands(source):
    with pytest.raises(UnsupportedInstructionError):
        translate(AsmParser().parse_string(source), init_vtype="sew=8,lmul=1", raw=True)
