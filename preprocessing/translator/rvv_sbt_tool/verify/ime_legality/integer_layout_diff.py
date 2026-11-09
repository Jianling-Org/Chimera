#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pair A100 integer/pack IME with current independent RVV expansions."""

import argparse
from collections import Counter, defaultdict
from itertools import zip_longest
import json
from pathlib import Path
from probe_support import replace_checked

from encoding import forms
from cases import MAX_AVL, Writer
import probe_support as shared

ROOT = shared.ROOT
FORMS = [
    f
    for f in forms()
    if f.family in {"base", "slide"} or f.mnemonic in {"smt.vpack.vv", "smt.vupack.vv"}
]
BY_ID = {f.id: f for f in FORMS}


def valid_registers(form, vd, a, b):
    try:
        form.encode(vd=vd, vs1=a, vs2=b)
    except ValueError:
        return False
    destination = set(range(vd, vd + form.destination_count))
    sources = {a, b} | ({a + 1} if form.slide else set())
    return destination.isdisjoint(sources)


def generate_cases(out):
    full, pilot = Writer(out), Writer(out / "pilot")

    def add(
        form,
        *,
        axis,
        sew=8,
        imm=0,
        vd=16,
        a=4,
        b=8,
        avl=MAX_AVL,
        policy=0,
        start=0,
        lmul=0,
        vcsr=0,
        fcsr=0,
        pattern=6,
        dump=True,
        preflight=False,
    ):
        if not valid_registers(form, vd, a, b):
            raise ValueError((form.id, vd, a, b, "native-illegal register tuple"))
        options = dict(
            axis=axis,
            sew=sew,
            imm=imm,
            vd=vd,
            a=a,
            b=b,
            avl=avl,
            policy=policy,
            start=start,
            lmul=lmul,
            vcsr=vcsr,
            fcsr=fcsr,
            pattern=pattern,
            dump=dump,
        )
        full.add(form, **options)
        if preflight:
            pilot.add(form, **options)

    for form in FORMS:
        for imm in form.immediates:
            for sew in (8, 16, 32, 64):
                maximum = 1024 // sew
                for policy in (0, 64, 128, 192):
                    for avl in range(maximum + 1):
                        add(
                            form,
                            axis="core_VL_policy",
                            sew=sew,
                            imm=imm,
                            avl=avl,
                            policy=policy,
                            preflight=policy == 0 and avl in {0, 1, maximum},
                        )
                for axis in ("vd", "A", "B", "A_equals_B"):
                    for value in range(32):
                        vd, a, b = (
                            (value, 4, 8)
                            if axis == "vd"
                            else (
                                (16, value, 8)
                                if axis == "A"
                                else (16, 4, value) if axis == "B" else (16, value, value)
                            )
                        )
                        if valid_registers(form, vd, a, b):
                            add(form, axis="register_" + axis, sew=sew, imm=imm, vd=vd, a=a, b=b)
                tuples = {
                    (16, 4, 8),
                    (0, 2, 31),
                    (2, 0, 31),
                    (4, 2, 31),
                    (6, 4, 31),
                    (16, 0, 0),
                    (16, 2, 2),
                    (16, 2, 3),
                    (16, 30, 31),
                    (0, 30, 31),
                    (30, 0, 1),
                    (16, 2, 6),
                    (16, 2, 7),
                    (16, 3, 6),
                    (16, 3, 7),
                }
                for vd in range(0, 32, 2):
                    tuples.add((vd, 2, 4) if vd == 0 else (vd, 0, 1))
                for vd, a, b in sorted(tuples):
                    if not valid_registers(form, vd, a, b):
                        continue
                    for pattern in (0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11):
                        add(
                            form,
                            axis="data_temporaries",
                            sew=sew,
                            imm=imm,
                            vd=vd,
                            a=a,
                            b=b,
                            pattern=pattern,
                            preflight=pattern == 6 and vd in {0, 2, 4, 6, 30},
                        )
                # All defined fcsr field values and all vcsr values are covered
                # in separate axes; the full cross product is not implied.
                for vcsr in range(8):
                    for frm in range(5):
                        for flags in (0, 31):
                            add(
                                form,
                                axis="CSR_vcsr",
                                sew=sew,
                                imm=imm,
                                vcsr=vcsr,
                                fcsr=(frm << 5) | flags,
                                preflight=vcsr == 7 and frm == 4 and flags == 31,
                            )
                for frm in range(5):
                    for flags in range(1, 31):
                        add(
                            form,
                            axis="CSR_fflags",
                            sew=sew,
                            imm=imm,
                            vcsr=(frm + flags) % 8,
                            fcsr=(frm << 5) | flags,
                        )
            for sew in (8, 16, 32, 64):
                for lmul in (1, 2, 3, 4, 5, 7):
                    for avl in (0, MAX_AVL):
                        add(
                            form,
                            axis="reject_LMUL",
                            sew=sew,
                            imm=imm,
                            lmul=lmul,
                            avl=avl,
                            dump=False,
                            preflight=lmul == 1 and sew == 8,
                        )
                # This suite covers m1. The separate mf4 suite validates that
                # supported mode; never classify it as native-illegal here.
                if form.dtype != "i8" or form.family not in {"base", "slide"}:
                    for avl in (0, MAX_AVL):
                        add(form, axis="reject_mf4", sew=sew, imm=imm, lmul=6, avl=avl, dump=False)
                for avl in (0, MAX_AVL):
                    for start in (1, 8, 16, 32, 64, 128, 511, 1023):
                        add(
                            form,
                            axis="reject_vstart",
                            sew=sew,
                            imm=imm,
                            avl=avl,
                            start=start,
                            dump=start in {1, 1023},
                            preflight=start == 1 and sew == 8,
                        )
                    for start in (1024, MAX_AVL):
                        add(form, axis="vstart_WARL", sew=sew, imm=imm, avl=avl, start=start)
        if form.family == "base" and form.dtype == "i8":
            for a in (2, 3):
                for b in (6, 7, 31):
                    for sew in (8, 16, 32, 64):
                        maximum = 1024 // sew
                        for policy in (0, 64, 128, 192):
                            for avl in range(maximum + 1):
                                add(
                                    form,
                                    axis="optimized_source_VL_policy",
                                    sew=sew,
                                    a=a,
                                    b=b,
                                    avl=avl,
                                    policy=policy,
                                    preflight=policy == 0 and avl in {0, maximum},
                                )
        if form.family in {"base", "slide"} and form.dtype == "i8":
            for vd, a in ((0, 2), (2, 4), (4, 2), (6, 2)):
                for sew in (8, 16, 32, 64):
                    maximum = 1024 // sew
                    for policy in (0, 64, 128, 192):
                        for avl in range(maximum + 1):
                            add(
                                form,
                                axis="fallback_destination_VL_policy",
                                sew=sew,
                                vd=vd,
                                a=a,
                                b=31,
                                avl=avl,
                                policy=policy,
                                preflight=policy == 0 and avl in {0, maximum},
                            )
    full.close()
    pilot.close()
    return full.count, pilot.count


def prepare(out):
    out.mkdir(parents=True, exist_ok=True)
    count, pilot = generate_cases(out)
    sequences = shared.build_bundle(out)
    source = shared.controller_source()
    needle = "    if (pattern == 7 && kind == 6) {"
    source = replace_checked(
        source,
        needle,
        """    if (pattern == 8 || pattern == 9)
        memset(input_vectors, pattern == 8 ? 0x87 : 0x78, sizeof(input_vectors));
    if (pattern == 10 || pattern == 11) {
        memset(input_vectors+a*128, pattern == 10 ? 0x87 : 0x78, (family & 32) ? 256 : 128);
        memset(input_vectors+b*128, pattern == 10 ? 0x78 : 0x87, 128);
        const uint32_t accumulators[] = {UINT32_C(0x7fffffff), UINT32_C(0x80000000),
            UINT32_C(0xffffffff), 0, 1, UINT32_C(0xfffffffe)};
        for (unsigned i=0; i<count*32; i++)
            memcpy(input_vectors+vd*128+i*4, &accumulators[i%6], 4);
    }
    if (pattern == 7 && kind == 6) {""",
    )
    (out / "paired_probe.c").write_text(source)
    (out / "runner.S").write_text(shared.runner_assembly())
    generated = (
        "cases.tsv",
        "cases.jsonl",
        "translated.S",
        "translated.bin",
        "sequences.tsv",
        "paired_probe.c",
        "runner.S",
    )
    manifest = {
        "cases": count,
        "pilot_cases": pilot,
        "single_instruction_sequences": sequences,
        "production_sources": {name: shared.digest(ROOT / name) for name in shared.SOURCE_FILES},
        "generated_files": {name: shared.digest(out / name) for name in generated},
        "m1_scope": True,
        "separate_mf4_validation": "mf4_diff.py covers the 16 Int8 forms",
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


def analyze(out, prefix):
    directory = out / "pilot" if prefix == "pilot" else out
    counts, groups, by_form = Counter(), defaultdict(Counter), defaultdict(Counter)
    core, optimized, fallback, registers, scalar_csrs = (defaultdict(set) for _ in range(5))
    failures = []
    with (
        (directory / "cases.jsonl").open() as metadata,
        (out / (prefix + "-native.jsonl")).open() as native_stream,
        (out / (prefix + "-translated.jsonl")).open() as translated_stream,
        (out / (prefix + "-native.states")).open("rb") as ns,
        (out / (prefix + "-translated.states")).open("rb") as ts,
    ):
        for ml, nl, tl in zip_longest(metadata, native_stream, translated_stream):
            if ml is None or nl is None or tl is None:
                raise ValueError("case/result count mismatch")
            meta, native, translated = json.loads(ml), json.loads(nl), json.loads(tl)
            form = BY_ID[meta["form"]]
            counts["pairs"] += 1
            try:
                if any(
                    (row["index"], row["word"]) != (meta["index"], meta["word"])
                    for row in (native, translated)
                ):
                    raise ValueError("case identity mismatch")
                if native["before_csr"] != translated["before_csr"]:
                    raise ValueError("native/translated incoming CSR states differ")
                before = [int(x, 16) for x in native["before_csr"]]
                if before[3:] != [meta["requested_vcsr"], meta["requested_fcsr"], 128]:
                    raise ValueError("requested vcsr/fcsr/vlenb not established")
                requested_type = int(meta["requested_vtype"], 16)
                vill = bool(before[1] >> 63)
                if not vill:
                    if before[1] != requested_type:
                        raise ValueError("requested vtype not established")
                    sew = 8 << ((before[1] >> 3) & 7)
                    code = before[1] & 7
                    numerator, denominator = (1 << code, 1) if code <= 3 else (1, 1 << (8 - code))
                    maximum = 1024 * numerator // (sew * denominator)
                    if before[0] != min(meta["requested_avl"], maximum):
                        raise ValueError("requested VL not established")
                if before[2] != (meta["requested_vstart"] & 1023):
                    raise ValueError("unexpected vstart WARL readback")
                legal = not vill and before[1] & 7 == 0 and before[2] == 0
                expected = (
                    ("retired", "retired") if legal else ("SIGILL_at_probe", "rejected_at_guard")
                )
                if (native["result"], translated["result"]) != expected:
                    raise ValueError(
                        ("unexpected outcome", expected, native["result"], translated["result"])
                    )
                for label, row in (("native", native), ("translated", translated)):
                    if row["done"] != 1 or row["phase"] != 2 or row["wait_status"] != 0:
                        raise ValueError((label, "incomplete probe"))
                    if row["gpr_changes"] != "00000000" or row["fpr_changes"] != "00000000":
                        raise ValueError((label, "GPR/FPR changed"))
                    if row["before_csr"] != row["after_csr"]:
                        raise ValueError((label, "CSR changed"))
                    if not legal:
                        fault = row["probe_pc"] if label == "native" else row["guard_pc"]
                        if row["fault_pc"] != fault or row["vector_changes"] != "00000000":
                            raise ValueError((label, "rejection location/state differs"))
                initial_native = shared.observation_state(ns, native)
                initial_translated = shared.observation_state(
                    ts, translated, initial_native[0] if initial_native else None
                )
                if legal and (initial_native is None or initial_translated is None):
                    raise ValueError("successful case lacks raw state")
                if (initial_native is None) != (initial_translated is None):
                    raise ValueError("inconsistent raw-state availability")
                if initial_native is not None:
                    if initial_native[1:] != initial_translated[1:]:
                        differing = [
                            i
                            for i, (a, b) in enumerate(
                                zip(initial_native[1], initial_translated[1])
                            )
                            if a != b
                        ]
                        raise ValueError(
                            ("full vector/FPR mismatch", len(differing), differing[:8])
                        )
                    lo, hi = meta["vd"] * 128, (meta["vd"] + form.destination_count) * 128
                    for label, state in (
                        ("native", initial_native),
                        ("translated", initial_translated),
                    ):
                        if state[1][:lo] != state[0][:lo] or state[1][hi:] != state[0][hi:]:
                            raise ValueError((label, "non-output vector bytes changed"))
                    counts["full_raw_state_pairs"] += 1
                status = "retired" if legal else "rejected"
                counts[status + "_pairs"] += 1
                by_form[form.id][status] += 1
                groups[meta["axis"]]["matched"] += 1
                if meta["axis"] == "core_VL_policy":
                    core[(form.id, meta["sew"], meta["imm"], meta["policy"])].add(before[0])
                if meta["axis"] == "optimized_source_VL_policy":
                    optimized[(form.id, meta["sew"], meta["policy"], meta["vs1"], meta["vs2"])].add(
                        before[0]
                    )
                if meta["axis"] == "fallback_destination_VL_policy":
                    fallback[(form.id, meta["sew"], meta["policy"], meta["vd"])].add(before[0])
                if legal:
                    registers[form.id].add(meta["vd"])
                    scalar_csrs[(form.id, meta["sew"], meta["imm"])].add((before[3], before[4]))
            except ValueError as error:
                failures.append(
                    {
                        "index": meta["index"],
                        "meta": meta,
                        "native": native,
                        "translated": translated,
                        "error": str(error),
                    }
                )
                groups[meta["axis"]]["failed"] += 1
        if ns.read(1) or ts.read(1):
            raise ValueError("unreferenced trailing state records")
    manifest = json.loads((out / "manifest.json").read_text())
    if counts["pairs"] != manifest["pilot_cases" if prefix == "pilot" else "cases"]:
        raise ValueError("executed case count differs from prepared count")
    inputs_changed = [
        name
        for name, sha in manifest["generated_files"].items()
        if shared.digest(out / name) != sha
    ]
    if inputs_changed:
        raise ValueError(("prepared input changed", inputs_changed))
    drift = [
        name
        for name, sha in manifest["production_sources"].items()
        if shared.digest(ROOT / name) != sha
    ]
    core_rows = [
        dict(
            form=f,
            sew=s,
            imm=i,
            policy=p,
            actual_VLs=sorted(v),
            complete=v == set(range(1024 // s + 1)),
        )
        for (f, s, i, p), v in sorted(core.items())
    ]
    opt_rows = [
        dict(
            form=f,
            sew=s,
            policy=p,
            A=a,
            B=b,
            actual_VLs=sorted(v),
            complete=v == set(range(1024 // s + 1)),
        )
        for (f, s, p, a, b), v in sorted(optimized.items())
    ]
    fallback_rows = [
        dict(
            form=f,
            sew=s,
            policy=p,
            vd=d,
            actual_VLs=sorted(v),
            complete=v == set(range(1024 // s + 1)),
        )
        for (f, s, p, d), v in sorted(fallback.items())
    ]
    if prefix == "full":
        if len(core_rows) != 448 or not all(x["complete"] for x in core_rows):
            raise ValueError("incomplete core actual-VL coverage")
        if len(opt_rows) != 384 or not all(x["complete"] for x in opt_rows):
            raise ValueError("incomplete source-optimization actual-VL coverage")
        if len(fallback_rows) != 1024 or not all(x["complete"] for x in fallback_rows):
            raise ValueError("incomplete fallback-destination actual-VL coverage")
        if any(values != set(range(0, 32, 2)) for values in registers.values()):
            raise ValueError("not all even destinations were exercised")
        if len(scalar_csrs) != 112 or any(
            {fcsr for _, fcsr in values} != set(range(160))
            or {vcsr for vcsr, _ in values} != set(range(8))
            for values in scalar_csrs.values()
        ):
            raise ValueError("incomplete defined fcsr/vcsr field-value coverage")
    summary = {
        "counts": dict(counts),
        "groups": groups,
        "forms": by_form,
        "failures": failures,
        "production_source_drift": drift,
        "core_actual_VL_policy_coverage": core_rows,
        "optimized_source_actual_VL_policy_coverage": opt_rows,
        "fallback_destination_actual_VL_policy_coverage": fallback_rows,
        "even_destinations": {f: sorted(v) for f, v in registers.items()},
        "scope": "m1 native-legal pairs; mf4 is validated separately; factorized register/data/CSR axes",
    }
    (out / (prefix + "-summary.json")).write_text(json.dumps(summary, indent=2) + "\n")
    print(
        json.dumps(
            {"counts": counts, "groups": groups, "failures": len(failures), "source_drift": drift},
            indent=2,
        )
    )
    if failures or drift:
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "analyze"))
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "results/integer-layout",
    )
    parser.add_argument("--prefix", choices=("pilot", "full"), default="full")
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(args.out)
    else:
        analyze(args.out, args.prefix)


if __name__ == "__main__":
    main()
