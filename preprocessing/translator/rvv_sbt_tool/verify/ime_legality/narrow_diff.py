#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and audit paired native/current-lowering A100 narrowing executions."""

import argparse
from collections import Counter, defaultdict
from itertools import zip_longest
import json
from pathlib import Path

from encoding import forms
from probe_support import (
    ROOT,
    SOURCE_FILES,
    build_bundle,
    controller_source,
    digest,
    observation_state,
    runner_assembly,
)
from cases import MAX_AVL, Writer

FORMS = [form for form in forms() if form.family == "layout" and form.destination_count == 1]
BY_ID = {form.id: form for form in FORMS}


def legal_widths(form):
    return (8, 16, 32, 64) if "pack4" in form.mnemonic else (8, 16, 32)


def generate_cases(out):
    writer = Writer(out)
    pilot = Writer(out / "pilot")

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
        writer.add(form, **options)
        if preflight:
            pilot.add(form, **options)

    for form in FORMS:
        for imm in form.immediates:
            for sew in legal_widths(form):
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
                            preflight=policy == 0 and avl in {0, maximum},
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
                        if vd in {a, b}:
                            continue
                        add(
                            form,
                            axis="register_" + axis,
                            sew=sew,
                            imm=imm,
                            vd=vd,
                            a=a,
                            b=b,
                            preflight=False,
                        )
                tuples = (
                    (16, 4, 8),
                    (0, 1, 2),
                    (1, 0, 2),
                    (2, 0, 1),
                    (0, 2, 2),
                    (1, 0, 0),
                    (2, 1, 1),
                    (31, 0, 2),
                    (31, 2, 1),
                    (1, 31, 31),
                    (30, 31, 31),
                    (0, 31, 31),
                    (31, 30, 30),
                )
                for vd, a, b in tuples:
                    for pattern in (0, 1, 2, 3, 4, 5, 6, 7):
                        add(
                            form,
                            axis="data_temporaries",
                            sew=sew,
                            imm=imm,
                            vd=vd,
                            a=a,
                            b=b,
                            pattern=pattern,
                            preflight=pattern == 7 and vd in {0, 31},
                        )
                for vcsr in range(8):
                    for frm in range(5):
                        for flags in (0, 31):
                            add(
                                form,
                                axis="CSR",
                                sew=sew,
                                imm=imm,
                                vcsr=vcsr,
                                fcsr=(frm << 5) | flags,
                                pattern=7,
                                preflight=vcsr == 7 and frm == 4 and flags == 31,
                            )
            for sew in (8, 16, 32, 64):
                for lmul in range(1, 8):
                    for policy in (0, 64, 128, 192):
                        for avl in (0, MAX_AVL):
                            add(
                                form,
                                axis="reject_LMUL",
                                sew=sew,
                                imm=imm,
                                lmul=lmul,
                                policy=policy,
                                avl=avl,
                                dump=False,
                                preflight=lmul == 1 and sew == 8 and policy == 0,
                            )
                for avl in (0, MAX_AVL):
                    starts = range(1, 1024) if imm == 0 else (1, 8, 32, 64, 128, 511, 1023)
                    for start in starts:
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
            if 64 not in legal_widths(form):
                for policy in (0, 64, 128, 192):
                    for avl in range(17):
                        add(
                            form,
                            axis="reject_SEW64",
                            sew=64,
                            imm=imm,
                            policy=policy,
                            avl=avl,
                            preflight=policy == 0 and avl in {0, 16},
                        )
    writer.close()
    pilot.close()
    return writer.count, pilot.count


def prepare(out):
    out.mkdir(parents=True, exist_ok=True)
    count, pilot = generate_cases(out)
    sequences = build_bundle(out)
    (out / "paired_probe.c").write_text(controller_source())
    (out / "runner.S").write_text(runner_assembly())
    manifest = {
        "cases": count,
        "pilot_cases": pilot,
        "single_instruction_sequences": sequences,
        "production_sources": {name: digest(ROOT / name) for name in SOURCE_FILES},
        "generated_files": {
            name: digest(out / name)
            for name in (
                "cases.tsv",
                "cases.jsonl",
                "translated.S",
                "translated.bin",
                "sequences.tsv",
                "paired_probe.c",
                "runner.S",
            )
        },
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


def analyze(out, prefix):
    directory = out / "pilot" if prefix == "pilot" else out
    counts, groups, failures = Counter(), defaultdict(Counter), []
    by_form = defaultdict(Counter)
    core_coverage, restart_coverage = defaultdict(set), defaultdict(set)
    with (
        (directory / "cases.jsonl").open() as meta_stream,
        (out / (prefix + "-native.jsonl")).open() as native_stream,
        (out / (prefix + "-translated.jsonl")).open() as translated_stream,
        (out / (prefix + "-native.states")).open("rb") as ns,
        (out / (prefix + "-translated.states")).open("rb") as ts,
    ):
        for ml, nl, tl in zip_longest(meta_stream, native_stream, translated_stream):
            if ml is None or nl is None or tl is None:
                raise ValueError("case/result count mismatch")
            meta, native, translated = json.loads(ml), json.loads(nl), json.loads(tl)
            counts["pairs"] += 1
            try:
                if any(
                    row["index"] != meta["index"] or row["word"] != meta["word"]
                    for row in (native, translated)
                ):
                    raise ValueError("case identity mismatch")
                if native["before_csr"] != translated["before_csr"]:
                    raise ValueError("incoming CSRs differ")
                before = [int(x, 16) for x in native["before_csr"]]
                actual_sew = 8 << ((before[1] >> 3) & 7)
                if before[3:] != [meta["requested_vcsr"], meta["requested_fcsr"], 128]:
                    raise ValueError("requested scalar CSR state was not established")
                if meta["axis"] == "core_VL_policy":
                    if before[0] != meta["requested_avl"] or before[1] != int(
                        meta["requested_vtype"], 16
                    ):
                        raise ValueError("requested core VL/vtype was not established")
                    core_coverage[(meta["form"], meta["sew"], meta["imm"], meta["policy"])].add(
                        before[0]
                    )
                if meta["imm"] == 0 and meta["axis"] in {"reject_vstart", "vstart_WARL"}:
                    restart_coverage[(meta["form"], meta["sew"], meta["requested_avl"] == 0)].add(
                        before[2]
                    )
                legal = (
                    not before[1] >> 63
                    and before[1] & 7 == 0
                    and before[2] == 0
                    and actual_sew in legal_widths(BY_ID[meta["form"]])
                )
                expected = (
                    ("retired", "retired") if legal else ("SIGILL_at_probe", "rejected_at_guard")
                )
                if (native["result"], translated["result"]) != expected:
                    raise ValueError(
                        (
                            "unexpected execution outcome",
                            expected,
                            native["result"],
                            translated["result"],
                        )
                    )
                for name, row in (("native", native), ("translated", translated)):
                    if row["done"] != 1 or row["phase"] != 2 or row["wait_status"] != 0:
                        raise ValueError((name, "incomplete probe"))
                    if (
                        row["gpr_changes"] != "00000000"
                        or row["fpr_changes"] != "00000000"
                        or row["before_csr"] != row["after_csr"]
                    ):
                        raise ValueError((name, "register/CSR preservation"))
                    if not legal and row["vector_changes"] != "00000000":
                        raise ValueError((name, "rejected instruction changed vectors"))
                    if name == "translated" and not legal and row["fault_pc"] != row["guard_pc"]:
                        raise ValueError("rejection PC is not exact unimp guard")
                nstate = observation_state(ns, native)
                tstate = observation_state(ts, translated, nstate[0] if nstate else None)
                if legal and (nstate is None or tstate is None):
                    raise ValueError("successful case lacks full raw state")
                if nstate is not None:
                    if nstate[1:] != tstate[1:]:
                        raise ValueError("native/translated vector or FPR state differs")
                    vd = meta["vd"] * 128
                    for name, state in (("native", nstate), ("translated", tstate)):
                        if (
                            state[1][:vd] != state[0][:vd]
                            or state[1][vd + 128 :] != state[0][vd + 128 :]
                        ):
                            raise ValueError((name, "non-output vector changed"))
                    counts["full_raw_state_pairs"] += 1
                counts["retired_pairs" if legal else "rejected_pairs"] += 1
                groups[meta["axis"]]["matched"] += 1
                by_form[meta["form"]]["retired" if legal else "rejected"] += 1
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
        for stream in (ns, ts):
            if stream.read(1):
                raise ValueError("unreferenced trailing state records")
    manifest = json.loads((out / "manifest.json").read_text())
    expected_count = manifest["pilot_cases"] if prefix == "pilot" else manifest["cases"]
    if counts["pairs"] != expected_count:
        raise ValueError("executed pair count differs from prepared manifest")
    changed_inputs = [
        name for name, sha in manifest["generated_files"].items() if digest(out / name) != sha
    ]
    if changed_inputs:
        raise ValueError(("prepared input artifacts changed", changed_inputs))
    drift = [
        name for name, sha in manifest["production_sources"].items() if digest(ROOT / name) != sha
    ]
    core = [
        {
            "form": form,
            "sew": sew,
            "imm": imm,
            "policy": policy,
            "actual_VLs": sorted(values),
            "complete": values == set(range(1024 // sew + 1)),
        }
        for (form, sew, imm, policy), values in sorted(core_coverage.items())
    ]
    restart = [
        {
            "form": form,
            "sew": sew,
            "zero_AVL": zero,
            "actual_vstart_values": sorted(values),
            "complete": values == set(range(1024)),
        }
        for (form, sew, zero), values in sorted(restart_coverage.items())
    ]
    if prefix == "full" and (
        len(core) != 224
        or not all(x["complete"] for x in core)
        or len(restart) != 32
        or not all(x["complete"] for x in restart)
    ):
        raise ValueError("incomplete actual VL/policy/vstart coverage")
    summary = {
        "counts": dict(counts),
        "groups": groups,
        "forms": by_form,
        "failures": failures,
        "production_source_drift": drift,
        "core_actual_VL_policy_coverage": core,
        "canonical_actual_vstart_coverage": restart,
        "scope": "paired native/current strict single-instruction lowering; full vectors for every retired case",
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
        "--out", type=Path, default=Path(__file__).resolve().parent / "results/narrow"
    )
    parser.add_argument("--prefix", choices=("pilot", "full"), default="full")
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(args.out)
    else:
        analyze(args.out, args.prefix)


if __name__ == "__main__":
    main()
