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
from riscv.extensions.rvv.translation.contracts import MaskPolicy, UnsupportedInstructionError, VStartPolicy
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
vs2r.v vsseg8e32.v vl1r.v vl1re8.v vrsub.vi vmsleu.vi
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
            if sew == 16 and opcode.startswith(("vf", "vmf")):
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
        ("vid.v v8, v0.t", 8, 8),
        ("vfmv.v.f v8, f0", 32, 1),
        ("vs2r.v v2, 0(t6)", 8, 1),
        ("vl1r.v v12, 0(t6)", 8, 1),
        ("vsseg8e32.v v8, (t6), v0.t", 16, 0.5),
        ("vsseg8e32.v v20, (t6)", 64, 2),
        ("vrsub.vi v8, v8, -4", 8, 1),
        ("vrsub.vi v8, v16, 0, v0.t", 64, 2),
        ("vmsleu.vi v0, v0, 1", 8, 1),
        ("vmsleu.vi v0, v16, -2, v0.t", 16, 2),
        ("vmsleu.vi v8, v16, -16", 32, 2),
        ("vmsleu.vi v8, v16, -2", 64, 1),
    )


_FP16_AND_SEGMENT_CASES = tuple(
    (source + (", v0.t" if masked else ""), sew, lmul)
    for source, sew, lmul in (
        ("vfmul.vv v8, v16, v24", 16, 1),
        ("vfmul.vv v8, v8, v16", 16, 8),
        ("vfmul.vv v8, v16, v16", 16, 2),
        ("vfadd.vv v1, v1, v2", 16, 1),
        ("vfadd.vv v8, v16, v24", 16, 8),
        ("vfncvt.f.f.w v1, v1", 16, 0.5),
        ("vfncvt.f.f.w v8, v8", 16, 4),
        ("vfncvt.f.f.w v8, v16", 16, 1),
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


def _case_source(opcode, spec):
    source_roles = {
        "fp-rs1": "f0", "fp-rd": "f1", "rd": "a4", "rs1": "a2", "base": "0(t6)",
        "byte-stride": "a2", "simm5": "-1", "uimm5": "5", "v0-mask": "v0",
    }
    operands = [source_roles.get(role, "v8" if "vd" in role or "vs3" in role else "v16" if "vs2" in role else "v24")
                for role in spec.operand_order]
    return f"{opcode} {', '.join(operands)}"


def _all_fp16_forms():
    specs = ScalarDispatcher().registry.snapshot()
    for opcode, spec in specs.items():
        if not opcode.startswith(("vf", "vmf")):
            continue
        source = _case_source(opcode, spec)
        for lmul in (0.5, 1, 4):
            yield source, 16, lmul
            if spec.mask_policy is MaskPolicy.V0_ONLY:
                yield source + ", v0.t", 16, lmul


def _restart_cases():
    specs = ScalarDispatcher().registry.snapshot()
    for opcode, spec in specs.items():
        if spec.vstart_policy is not VStartPolicy.ARCHITECTURAL:
            continue
        sew = min(spec.supported_sews or {32})
        eew = re.search(r"e(?:i)?(8|16|32|64)\.v$", opcode)
        if eew and spec.category.startswith("memory") and not spec.vtype_independent:
            sew = int(eew[1])
        source = _case_source(opcode, spec)
        yield source, sew, 1
        if spec.mask_policy is MaskPolicy.V0_ONLY:
            yield source + ", v0.t", sew, 1
    yield "vfncvt.f.xu.w v8, v8, v0.t", 32, 4
    yield "vslide1down.vx v8, v8, a2, v0.t", 8, 2
    yield "vmseq.vi v0, v16, -1, v0.t", 8, 2
    yield "vmandn.mm v0, v0, v16", 8, 2

_HALF_PRODUCTS = (
    (0x7d00, 0x3c00), (0x7c00, 0), (0xfc00, 0x4000), (0xfe00, 0x3c00),
    (0x0400, 0x3bff), (0x0400, 0x3bfe), (0x03ff, 0x3c01), (0x83ff, 0x3c01),
    (0x0001, 0x3800), (0x8001, 0x3800), (0x7bff, 0x3c01), (0xfbff, 0x3c01),
    (0x0000, 0xbc00), (0x8000, 0xbc00), (0x3c01, 0x3c01), (0x3bff, 0x3bff),
)

_HALF_SUMS = (
    (0x7d00, 0x3c00), (0x7c00, 0xfc00), (0xfe00, 0x3c00), (0x8000, 0x8000),
    (0x8000, 0x0000), (0xbc00, 0x3c00), (0x0400, 0x83ff), (0x0001, 0x0001),
    (0x3c00, 0x1000), (0x3c01, 0x1000), (0xbc00, 0x9000), (0xbc01, 0x9000),
    (0x7bff, 0x4c00), (0xfbff, 0xcc00), (0x7bff, 0x0001), (0x7bff, 0x8001),
)

_NARROW_INPUTS = (
    0x00000000, 0x80000000, 0x7f800000, 0xff800000, 0x7f800001, 0xffc00001,
    0x00000001, 0x807fffff, 0x00800000, 0xb3000000, 0x32ffffff, 0x33000000, 0x33000001,
    0x387fc000, 0x387fdfff, 0x387fe000, 0x387fe001, 0x387ff000, 0x38800000,
    0x477fe000, 0x477fefff, 0x477ff000, 0x477ff001, 0xc77ff000, 0x7f7fffff,
)


def _case_state(insn, spec, sew, vl, vlmax, vtype, mask, vxrm, sticky):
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
    elif insn.opcode == "vmsleu.vi":
        maximum = (1 << sew) - 1
        values = (maximum, maximum - 1, maximum - 2, 0, 1, 2, 15, 16,
                  maximum - 15, maximum - 14, 1 << (sew - 1))
        for lane in range(vlmax):
            write(insn.operands[1], lane, sew // 8, values[lane % len(values)])
    elif sew == 16 and insn.opcode in {"vfmul.vv", "vfadd.vv"}:
        pairs = _HALF_PRODUCTS if insn.opcode == "vfmul.vv" else _HALF_SUMS
        rng = Random(317 + vl)
        for lane in range(vlmax):
            if lane < len(pairs):
                lhs, rhs = pairs[lane]
            else:
                lhs, rhs = (rng.randrange(1 << 16) for _ in range(2))
            write(insn.operands[1], lane, 2, lhs)
            write(insn.operands[2], lane, 2, rhs)
    elif sew == 16 and insn.opcode == "vfncvt.f.f.w":
        rng = Random(317 + vl)
        for lane in range(vlmax):
            value = _NARROW_INPUTS[lane] if lane < len(_NARROW_INPUTS) else rng.getrandbits(32)
            write(insn.operands[1], lane, 4, value)
    elif sew == 16 and insn.opcode == "vfwadd.wv":
        wide_values = (0x3f800000, 0xbf800000, 0x80000000, 0, 1, 0x7f800000, 0xff800000, 0x7f800001)
        for lane in range(vlmax):
            write(insn.operands[1], lane, 4, wide_values[lane % len(wide_values)])
            write(insn.operands[2], lane, 2, _HALF_PRODUCTS[lane % len(_HALF_PRODUCTS)][0])
    elif sew == 16 and insn.opcode.startswith(("vf", "vmf")):
        rng = Random(319 + vl)
        half_bits = (0x7d01, 0x7e20, 0xfc00, 0x7c00, 0x8000, 0, 1, 0x8001, 0x0400,
                     0x03ff, 0x3c01, 0xbc01, 0x7bff, 0xfbff, 0x1000, 0x7fff, 0x8002)
        mode_inputs = (0x7f800001, 0x7fc00005, 0x3f800001, 0x80000000, 0, 0x477fe000,
                       0x477ff000, 0xff800000, 0x3a000000, 0x7f800000)
        for index, (role, reg) in enumerate(zip(spec.operand_order, insn.operands)):
            if not reg.startswith("v") or "mask" in role:
                continue
            width = 4 if "wide" in role or insn.opcode.startswith("vfwred") and ("vd" in role or "vs1" in role) else 2
            values = mode_inputs if width == 4 else half_bits
            if insn.opcode == "vfncvt.f.xu.w" and width == 4:
                values = (0, 1, 1025, 2049, 65503, 65504, 65519, 65520, 65521, 0xffffffff)
            if role.endswith("-m1"):
                write(reg, 0, width, values[vl % len(values)])
                continue
            for lane in range(vlmax):
                value = values[(lane * (2 * index + 1) + index) % len(values)] if lane < len(values) else rng.getrandbits(width * 8)
                write(reg, lane, width, value)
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


def _fixture(scalar_translate, cases=None, *, restart=False):
    native, scalar, probes, rows, descriptions, inputs = [], [], [], [], [], bytearray()
    parser = AsmParser()
    registry = ScalarDispatcher().registry
    for index, (source, sew, lmul) in enumerate(_cases() if cases is None else cases):
        insn = parser.parse_string(source)[0]
        opcode = insn.opcode
        spec = registry.require(opcode)
        init = f"sew={sew},lmul={lmul},tu,mu"
        state = StateTracker(vlenb=VREG_SIZE)
        state.apply_vtype_spec(parse_init_vtype(init))
        vlmax = state.get_vlmax()
        offset = _BASE + (1 if opcode in {"vs2r.v", "vs8r.v", "vse8.v"} else (2 if opcode == "vl1re16.v" else 0))
        setup = f"    lla t6,memory\n    addi t6,t6,{offset}\n    fmv.d.x ft0,a0\n    mv a2,a1\n"
        csr_setup = (
            f"    lla t3,simulated_cpu_state\n    li t4,{CSR_OFFSETS['vcsr']}\n    add t3,t3,t4\n"
            "    ld t3,0(t3)\n    csrw vcsr,t3\n"
        )
        if restart:
            csr_setup += (f"    lla t3,simulated_cpu_state\n    li t4,{CSR_OFFSETS['vstart']}\n    add t3,t3,t4\n"
                          "    ld t3,0(t3)\n    csrw vstart,t3\n")
        output = {
            "vcpop.m": "mv a0,a4", "vmv.x.s": "mv a0,a4", "vfmv.f.s": "fmv.x.d a0,ft1",
        }.get(opcode, "li a0,0")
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
            modes = range(4) if not restart and opcode in _FIXED and vl in {7, 9, vlmax} else (0,)
            for vxrm in modes:
                fp = 0xFFFFFFFF3F800001 if sew == 32 else 0x3FF0000000000001
                if sew == 16 and opcode.startswith(("vf", "vmf")):
                    fp = (0xFFFFFFFFFFFF3C01, 0xFFFFFFFFFFFF7D01, 0xFFFFFFFFFFFF8000,
                          0xFFFFFFFFFFFF0001, 0x3C01)[vl % 5]
                if sew == 32 and vl == 7:
                    fp &= 0xffffffff
                integer = 0xfffffffffffffffb
                if opcode.startswith(("vlse", "vsse", "vlsseg", "vssseg")):
                    segment = re.search(r"seg([2-8])e(8|16|32|64)", opcode)
                    stride = max(12, int(segment[1]) * int(segment[2]) // 8) if segment else 12
                    integer = (-stride if vl == 7 else stride) & ((1 << 64) - 1)
                elif opcode == "vnclipu.wx":
                    integer = (0, 1, 33, 63)[vxrm]
                elif opcode in {"vsaddu.vx", "vssubu.vx", "vmax.vx"} and vl == 1:
                    integer = 0
                frm = vxrm if opcode in _FIXED else vl % 5
                frm_modes = range(5) if not restart and sew == 16 and opcode.startswith(("vf", "vmf")) else (frm,)
                data = _case_state(insn, spec, sew, vl, vlmax, state.vtype, mask, vxrm, vl % 2)
                starts = sorted({1, min(65, max(1, vl - 1)), min(1023, vl + 1)}) if restart else (0,)
                if restart and spec.vtype_independent:
                    whole = re.fullmatch(r"(?:vmv|v[ls])([1248])r(?:e(8|16|32|64))?\.v", opcode)
                    eew = sew if opcode.startswith("vmv") else int(whole[2] or 8)
                    evl = int(whole[1]) * VREG_SIZE * 8 // eew
                    starts = [start for start in starts if start < evl]
                for start, rounding in product(starts, frm_modes):
                    struct.pack_into("<Q", data, _GUARD + CSR_OFFSETS["vstart"], start)
                    inputs.extend(data)
                    rows.append((name, rounding, fp, integer))
                    descriptions.append(
                        f"{source} e{sew} m{lmul} VL={vl} vstart={start} vxrm={vxrm} frm={rounding} mask={masks.index(mask)}"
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


def _check_fixture(tmp_path, tools, cases=None, *, restart=False, **execute_options):
    native, scalar, probes, rows, descriptions, inputs = _fixture(
        lambda source, sew, lmul: _translate(source, sew, lmul, "scalar"), cases, restart=restart,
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


def test_scalar_all_registered_fp16_opcodes_match_native_rvv(tmp_path, memory_riscv_tools):
    _check_fixture(tmp_path, memory_riscv_tools, _all_fp16_forms(),
                   march="rv64gcv_zfh_zvfh", cpu_extensions=",zfh=true,zvfh=true")


def test_scalar_all_restartable_opcodes_match_native_rvv(tmp_path, memory_riscv_tools):
    _check_fixture(tmp_path, memory_riscv_tools, _restart_cases(), restart=True,
                   march="rv64gcv_zfh_zvfh", cpu_extensions=",zfh=true,zvfh=true")


@pytest.mark.parametrize("source", [
    "vs2r.v v3,0(t6)", "vsseg8e32.v v8,0(t6)", "vl1r.v v12,0(t6),v0.t",
    "vrsub.vi v8,v16,16", "vmsleu.vi v8,v16,16", "vmsleu.vi v0,v0,1,v0.t",
    "vmerge.vxm v8,v16,a2,v1", "vmerge.vxm v8,v0,a2,v0",
    "vslide1up.vx v8,v8,a2", "vs8r.v v7,0(t6)",
    "vwaddu.vv v8,v8,v24", "vwmaccsu.vx v8,a2,v9", "vlsseg8e8.v v28,0(t6),a2",
    "vlseg3e8.v v30,0(t6)", "vloxseg3ei16.v v8,0(t6),v10",
])
def test_scalar_corpus_rejects_reserved_operands(source):
    with pytest.raises(UnsupportedInstructionError):
        translate(AsmParser().parse_string(source), init_vtype="sew=8,lmul=1", raw=True)
