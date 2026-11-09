#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Four floating IME forms: native FP16 and separate BF16 target/oracle tests."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct

from encoding import forms
from cases import MAX_AVL, Writer
import hp_diff as common
from probe_support import initial_vectors

OUT = Path(__file__).resolve().parent / "results/fp"
FORMS = [f for f in forms() if f.family == "fp"]
BY_ID = {f.id: f for f in FORMS}
BASE = bytes(initial_vectors())


def source_bits(value, source_format):
    return (
        int.from_bytes(struct.pack("<e", value), "little")
        if source_format == "fp16"
        else int.from_bytes(struct.pack("<f", value), "little") >> 16
    )


def valid(form, vd, a, b):
    try:
        form.encode(vd=vd, vs1=a, vs2=b)
    except ValueError:
        return False
    return {vd, vd + 1}.isdisjoint({a, b} | ({a + 1} if form.slide else set()))


def inputs_for(form, vd, a, b, pattern, block, source_format):
    raw = bytearray(BASE)
    one = source_bits(1.0, source_format)
    tiny = source_bits(2**-14, source_format)
    big = source_bits(32768.0, source_format)
    fraction_bits = 10 if source_format == "fp16" else 7
    bias = 15 if source_format == "fp16" else 127
    aa = [
        ((i & 1) << 15)
        | ((bias - 14 + (i * 7) % 29) << fraction_bits)
        | ((i * 37 + 19) & ((1 << fraction_bits) - 1))
        for i in range((8 + form.slide) * 8)
    ]
    bb = [
        (((i + 1) & 1) << 15)
        | ((bias - 14 + (i * 11) % 29) << fraction_bits)
        | ((i * 53 + 7) & ((1 << fraction_bits) - 1))
        for i in range(64)
    ]
    cc = [0x3F000000 + i * 0x1000 for i in range(64)]
    if pattern in {"all_A_bits", "all_B_bits", "C32_grid"}:
        aa = [0] * len(aa)
        bb = [0] * 64
        cc = [0] * 64
        for row in range(8):
            aa[(row + form.slide) * 8] = one
        for col in range(8):
            bb[col * 8] = one
        if pattern == "all_A_bits":
            for row in range(8):
                aa[(row + form.slide) * 8] = block * 8 + row
        if pattern == "all_B_bits":
            for col in range(8):
                bb[col * 8] = block * 8 + col
        if pattern == "C32_grid":
            suffix = (0, 1, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF, 0x1234, 0xABCD)
            cc = [((block * 64 + i) << 16) | suffix[(block * 64 + i) & 7] for i in range(64)]
    elif pattern != "prng":
        terms_a = [one] * 8
        terms_b = [one] * 8
        c = 0
        inf = 0x7C00 if source_format == "fp16" else 0x7F80
        qnan = 0x7E55 if source_format == "fp16" else 0x7FC1
        snan = 0x7C01 if source_format == "fp16" else 0x7F81
        if pattern == "C_first":
            c = 0x4B800000
        elif pattern == "C_tie":
            terms_a = [source_bits(2**-12, source_format)] * 8
            terms_b = terms_a[:]
            c = 0x3F800000
        elif pattern.startswith("gap"):
            gap = int(pattern[3:])
            exp = 30 - gap
            terms_a = [big, source_bits(2.0 ** (exp // 2), source_format), big | 0x8000] + [0] * 5
            terms_b = [big, source_bits(2.0 ** (exp - exp // 2), source_format), big] + [0] * 5
        elif pattern == "normalized_carry":
            terms_a = [
                source_bits(49152, source_format),
                source_bits(2**-8, source_format),
                source_bits(-49152, source_format),
            ] + [0] * 5
            terms_b = [
                source_bits(49152, source_format),
                source_bits(2**-8, source_format),
                source_bits(49152, source_format),
            ] + [0] * 5
        elif pattern == "qnan_C_inf":
            terms_a = [inf, inf | 0x8000] + [0] * 6
            terms_b = [one] * 8
            c = 0x7FC01234
        elif pattern == "snan":
            terms_a = [snan] + [0] * 7
        elif pattern == "qnan":
            terms_a = [qnan] + [0] * 7
        elif pattern == "inf_zero":
            terms_a = [inf] + [0] * 7
            terms_b = [0] * 8
        elif pattern == "DAZ":
            terms_a = [1] + [0] * 7
        elif pattern == "C_subnormal":
            terms_a = [0] * 8
            c = 1
        elif pattern == "C_negative_subnormal":
            terms_a = [0x8000] * 8
            c = 0x80000001
        elif pattern == "C_min_normal":
            terms_a = [0] * 8
            c = 0x00800000
        elif pattern == "negative_zero":
            terms_a = [0x8000] * 8
            c = 0x80000000
        elif pattern == "C_inside":
            terms_a = [one, source_bits(2**-12, source_format)] + [0] * 6
            terms_b = terms_a[:]
            c = 0xBF800000
        aa = terms_a * (8 + form.slide)
        bb = terms_b * 8
        cc = [c] * 64
    for reg, values, fmt in ((a, aa, "H"), (b, bb, "H"), (vd, cc, "I")):
        payload = b"".join(struct.pack("<" + fmt, x) for x in values)
        raw[reg * 128 : reg * 128 + len(payload)] = payload
    return bytes(raw)


def generate(out, source_format):
    out.mkdir(parents=True, exist_ok=True)
    full, pilot = Writer(out), Writer(out / "pilot")
    cache = {}
    with (out / "inputs.bin").open("wb") as payload, (out / "pilot/inputs.bin").open("wb") as small:

        def add(
            form,
            axis,
            *,
            sew=8,
            vd=16,
            a=4,
            b=8,
            avl=MAX_AVL,
            policy=0,
            start=0,
            lmul=0,
            vcsr=0,
            fcsr=0,
            pattern="prng",
            block=0,
            dump=True,
            preflight=False,
        ):
            if not valid(form, vd, a, b):
                raise ValueError((form.id, vd, a, b))
            key = (form.id, vd, a, b, pattern, block)
            raw = cache.get(key)
            if raw is None:
                raw = inputs_for(form, vd, a, b, pattern, block, source_format)
                if not pattern.startswith(("all_", "C32_")):
                    cache[key] = raw
            kwargs = dict(
                axis=axis,
                sew=sew,
                vd=vd,
                a=a,
                b=b,
                avl=avl,
                policy=policy,
                start=start,
                lmul=lmul,
                vcsr=vcsr,
                fcsr=fcsr,
                pattern=0,
                dump=dump,
            )
            full.add(form, **kwargs)
            payload.write(raw)
            if preflight:
                pilot.add(form, **kwargs)
                small.write(raw)

        for form in FORMS:
            for sew in (8, 16, 32, 64):
                maximum = 1024 // sew
                for policy in (0, 64, 128, 192):
                    for vl in range(maximum + 1):
                        add(
                            form,
                            "core_VL_policy",
                            sew=sew,
                            avl=vl,
                            policy=policy,
                            preflight=policy == 0 and vl in {0, maximum},
                        )
                    for vd in range(0, 32, 2):
                        a = 4 if vd == 2 else 2
                        b = 12 if vd == 8 else 8
                        for vl in range(maximum + 1):
                            add(
                                form,
                                "destination_VL_policy",
                                sew=sew,
                                vd=vd,
                                a=a,
                                b=b,
                                avl=vl,
                                policy=policy,
                                preflight=policy == 0 and vl in {0, maximum} and vd in {0, 2, 30},
                            )
                for axis in ("A", "B", "A_equals_B"):
                    for value in range(32):
                        a, b = (
                            (value, 8)
                            if axis == "A"
                            else (4, value) if axis == "B" else (value, value)
                        )
                        if valid(form, 16, a, b):
                            add(form, "register_" + axis, sew=sew, a=a, b=b)
                for vd, a, b in (
                    (0, 2, 31),
                    (2, 0, 1),
                    (16, 30, 31),
                    (30, 0, 1),
                    (16, 2, 2),
                    (16, 2, 3),
                ):
                    if valid(form, vd, a, b):
                        for pattern in (
                            "C_first",
                            "C_tie",
                            "gap46",
                            "gap47",
                            "normalized_carry",
                            "qnan_C_inf",
                            "snan",
                            "qnan",
                            "inf_zero",
                            "DAZ",
                            "C_subnormal",
                            "C_negative_subnormal",
                            "C_min_normal",
                            "negative_zero",
                            "C_inside",
                        ):
                            add(
                                form,
                                "data_classes",
                                sew=sew,
                                vd=vd,
                                a=a,
                                b=b,
                                pattern=pattern,
                                preflight=sew == 8 and vd in {0, 30},
                            )
                for vc in range(8):
                    for frm in range(5):
                        for flags in (0, 31):
                            add(
                                form,
                                "CSR_vcsr",
                                sew=sew,
                                vcsr=vc,
                                fcsr=frm << 5 | flags,
                                preflight=vc == 7 and frm == 4 and flags == 31,
                            )
                for frm in range(5):
                    for flags in range(1, 31):
                        add(
                            form,
                            "CSR_fflags",
                            sew=sew,
                            vcsr=(frm + flags) % 8,
                            fcsr=frm << 5 | flags,
                            preflight=frm == 3 and flags == 2,
                        )
                for lm in range(1, 8):
                    for vl in (0, MAX_AVL):
                        add(
                            form,
                            "reject_LMUL",
                            sew=sew,
                            lmul=lm,
                            avl=vl,
                            dump=False,
                            preflight=sew == 8 and lm == 6,
                        )
                for start in (1, 8, 16, 32, 64, 128, 511, 1023):
                    for vl in (0, MAX_AVL):
                        add(form, "reject_vstart", sew=sew, start=start, avl=vl, dump=start == 1)
            for pattern in ("all_A_bits", "all_B_bits"):
                for block in range(8192):
                    add(
                        form,
                        pattern,
                        sew=32,
                        pattern=pattern,
                        block=block,
                        preflight=block in {0, 128, 3968, 8191},
                    )
            for block in range(1024):
                add(
                    form,
                    "C32_grid",
                    sew=32,
                    pattern="C32_grid",
                    block=block,
                    preflight=block in {0, 510, 1023},
                )
    full.close()
    pilot.close()
    (out / "count.json").write_text(
        json.dumps(
            {
                "cases": full.count,
                "pilot_cases": pilot.count,
                "source_format": source_format,
                "BF16_native_validated": False,
            },
            indent=2,
        )
        + "\n"
    )
    print("generated", full.count, "pilot", pilot.count)


def audit_payload_axes(out, prefix, target_only=False):
    folder = out / "pilot" if prefix == "pilot" else out
    names = (prefix + "-target") if target_only else (prefix + "-native")
    a_bits = defaultdict(set)
    b_bits = defaultdict(set)
    c_prefix = defaultdict(set)
    dest = defaultdict(set)
    with (
        (folder / "cases.jsonl").open() as ms,
        (out / (names + ".jsonl")).open() as obs,
        (out / (names + ".states")).open("rb") as raw,
    ):
        for ml, ol in zip(ms, obs):
            m, o = json.loads(ml), json.loads(ol)
            if o["result"] != "retired":
                continue
            if o["state_offset"] < 0:
                raise ValueError("successful payload missing")
            raw.seek(o["state_offset"])
            data = raw.read(4096)
            form = BY_ID[m["form"]]
            if m["axis"] == "destination_VL_policy":
                dest[(form.id, m["sew"], m["policy"], m["vd"])].add(int(o["before_csr"][0], 16))
            if m["axis"] == "all_A_bits":
                a_bits[form.id].update(
                    struct.unpack_from("<H", data, m["vs1"] * 128 + (row + form.slide) * 16)[0]
                    for row in range(8)
                )
            if m["axis"] == "all_B_bits":
                b_bits[form.id].update(
                    struct.unpack_from("<H", data, m["vs2"] * 128 + col * 16)[0] for col in range(8)
                )
            if m["axis"] == "C32_grid":
                c_prefix[form.id].update(
                    x >> 16 for x in struct.unpack_from("<64I", data, m["vd"] * 128)
                )
    if prefix == "full":
        if len(dest) != 1024 or any(v != set(range(1024 // k[1] + 1)) for k, v in dest.items()):
            raise ValueError("incomplete FP all-destination VL profiles")
        if any(
            len(t) != 4 or any(v != set(range(65536)) for v in t.values())
            for t in (a_bits, b_bits, c_prefix)
        ):
            raise ValueError("incomplete FP input or C-prefix payload coverage")
    p = out / (prefix + ("-target-summary.json" if target_only else "-summary.json"))
    s = json.loads(p.read_text())
    s.update(
        family="fp",
        scope=(
            "A100 standard RVV target versus integer oracle only"
            if target_only
            else "native floating IME / current RVV / independent normalized-47-bit integer oracle"
        ),
        all_destination_VL_profiles=len(dest),
        all_A_patterns={k: len(v) for k, v in a_bits.items()},
        all_B_patterns={k: len(v) for k, v in b_bits.items()},
        C32_upper16_grid={k: len(v) for k, v in c_prefix.items()},
        C32_all_bit_patterns_exhausted=False,
    )
    p.write_text(json.dumps(s, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("generate", "build", "analyze", "analyze-target"))
    p.add_argument("--out", type=Path, default=OUT)
    p.add_argument("--format", choices=("fp16", "bf16"))
    p.add_argument("--cpu", type=int, choices=(8, 9), default=9)
    p.add_argument("--prefix", choices=("pilot", "full"), default="full")
    a = p.parse_args()
    if a.action == "generate":
        if a.format is None:
            p.error("generate requires --format")
        generate(a.out, a.format)
    elif a.action == "build":
        if a.format is None:
            p.error("build requires --format")
        common.build(a.out, a.format, a.cpu)
    elif a.action == "analyze":
        common.analyze(a.out, a.prefix, family="fp")
        audit_payload_axes(a.out, a.prefix)
    else:
        common.analyze_target(a.out, a.prefix, family="fp")
        audit_payload_axes(a.out, a.prefix, target_only=True)
