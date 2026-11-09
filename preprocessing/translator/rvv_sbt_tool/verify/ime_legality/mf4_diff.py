#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Probe A100 mf4 integer legality and compare independent RVV expansions."""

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
ALL_FORMS = [f for f in forms() if f.family in {"base", "slide", "layout"}]
FORMS = [f for f in ALL_FORMS if f.family in {"base", "slide"} and f.dtype == "i8"]
BY_ID = {f.id: f for f in ALL_FORMS}
DEFAULT_OUT = Path(__file__).resolve().parent / "results/mf4"


def mf4_model(meta, initial):
    form = BY_ID[meta["form"]]
    vd, a, b = meta["vd"], meta["vs1"], meta["vs2"]
    if vd >= 31:
        raise ValueError("destination pair exceeds physical register state")
    source = initial[a * 128 : a * 128 + 32]
    if form.slide:
        source += initial[(a + 1) * 128 : (a + 1) * 128 + 32]
    right = initial[b * 128 : b * 128 + 32]
    sa = form.suffix in {"", "su"}
    sb = form.suffix in {"", "us"}
    expected = bytearray(initial)
    for row in range(4):
        for col in range(4):
            lane = row * 4 + col
            offset = (vd + lane // 8) * 128 + (lane % 8) * 4
            total = int.from_bytes(initial[offset : offset + 4], "little")
            for k in range(8):
                av, bv = source[(row + form.slide) * 8 + k], right[col * 8 + k]
                total += (av - 256 if sa and av >= 128 else av) * (
                    bv - 256 if sb and bv >= 128 else bv
                )
            expected[offset : offset + 4] = (total & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(expected)


def valid_registers(form, vd, a, b):
    try:
        form.encode(vd=vd, vs1=a, vs2=b)
    except ValueError:
        return False
    destinations = set(range(vd, vd + form.destination_count))
    sources = {a, b} | ({a + 1} if form.slide else set())
    return destinations.isdisjoint(sources)


def sources_for_destination(vd):
    a = 4 if vd == 2 else 2
    b = 8 if vd == 30 else 31
    return a, b


def paired_cases(out):
    full, pilot = Writer(out), Writer(out / "pilot")

    def add(
        form,
        *,
        axis,
        sew=8,
        lmul=6,
        policy=0,
        avl=MAX_AVL,
        start=0,
        vd=16,
        a=4,
        b=8,
        imm=0,
        pattern=6,
        vcsr=0,
        fcsr=0,
        dump=True,
        preflight=False,
    ):
        if not valid_registers(form, vd, a, b):
            raise ValueError((form.id, vd, a, b, "illegal register tuple"))
        values = dict(
            axis=axis,
            sew=sew,
            lmul=lmul,
            policy=policy,
            avl=avl,
            start=start,
            vd=vd,
            a=a,
            b=b,
            imm=imm,
            pattern=pattern,
            vcsr=vcsr,
            fcsr=fcsr,
            dump=dump,
        )
        full.add(form, **values)
        if preflight:
            pilot.add(form, **values)

    for form in FORMS:
        for sew in (8, 16, 32, 64):
            maximum = 256 // sew
            for policy in (0, 64, 128, 192):
                for avl in range(maximum + 1):
                    add(
                        form,
                        axis="mf4_core_VL_policy",
                        sew=sew,
                        policy=policy,
                        avl=avl,
                        preflight=policy == 0 and avl in {0, 1, maximum},
                    )
                for vd in range(0, 32, 2):
                    a, b = sources_for_destination(vd)
                    for avl in range(maximum + 1):
                        add(
                            form,
                            axis="mf4_destination_VL_policy",
                            sew=sew,
                            policy=policy,
                            avl=avl,
                            vd=vd,
                            a=a,
                            b=b,
                            preflight=policy == 0 and avl in {0, maximum} and vd in {0, 2, 4, 30},
                        )
            for axis in ("A", "B", "A_equals_B"):
                for value in range(32):
                    a, b = (
                        (value, 8) if axis == "A" else (4, value) if axis == "B" else (value, value)
                    )
                    if valid_registers(form, 16, a, b):
                        add(form, axis="mf4_register_" + axis, sew=sew, a=a, b=b)
            tuples = (
                (16, 4, 8),
                (0, 2, 31),
                (2, 0, 31),
                (4, 2, 31),
                (6, 2, 31),
                (16, 0, 0),
                (16, 2, 2),
                (16, 2, 3),
                (16, 30, 31),
                (0, 30, 31),
                (30, 0, 1),
                (30, 31, 31),
                (16, 3, 6),
                (16, 2, 6),
            )
            for vd, a, b in tuples:
                if not valid_registers(form, vd, a, b):
                    continue
                for pattern in (0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13):
                    add(
                        form,
                        axis="mf4_data_partial_state",
                        sew=sew,
                        vd=vd,
                        a=a,
                        b=b,
                        pattern=pattern,
                        preflight=pattern in {6, 10, 12, 13} and vd in {0, 30},
                    )
            for vc in range(8):
                for frm in range(5):
                    for flags in (0, 31):
                        add(
                            form,
                            axis="mf4_CSR",
                            sew=sew,
                            vcsr=vc,
                            fcsr=(frm << 5) | flags,
                            pattern=10,
                            preflight=vc == 7 and frm == 4 and flags == 31,
                        )
            for frm in range(5):
                for flags in range(1, 31):
                    add(
                        form,
                        axis="mf4_CSR_fflags",
                        sew=sew,
                        vcsr=(frm + flags) % 8,
                        fcsr=(frm << 5) | flags,
                        pattern=11,
                    )
            for avl in (0, MAX_AVL):
                for start in range(1, 1024):
                    add(
                        form,
                        axis="mf4_reject_vstart",
                        sew=sew,
                        avl=avl,
                        start=start,
                        dump=start in {1, 1023},
                        preflight=start == 1 and sew == 8,
                    )
                for start in (1024, MAX_AVL):
                    add(form, axis="mf4_vstart_WARL", sew=sew, avl=avl, start=start)
                for lmul in (1, 2, 3, 4, 5, 7):
                    add(
                        form,
                        axis="reject_other_LMUL",
                        sew=sew,
                        lmul=lmul,
                        avl=avl,
                        dump=False,
                        preflight=lmul == 1 and sew == 8,
                    )
            for vd in (0, 2, 4, 6, 16, 30):
                a, b = sources_for_destination(vd)
                for policy in (0, 64, 128, 192):
                    for avl in (0, 1, MAX_AVL):
                        add(
                            form,
                            axis="m1_regression",
                            sew=sew,
                            lmul=0,
                            policy=policy,
                            avl=avl,
                            vd=vd,
                            a=a,
                            b=b,
                            preflight=policy == 0 and avl == 0,
                        )
    for form in ALL_FORMS:
        if form in FORMS:
            continue
        for imm in form.immediates:
            for sew in (8, 16, 32, 64):
                for policy in (0, 64, 128, 192):
                    for avl in (0, MAX_AVL):
                        add(
                            form,
                            axis="reject_non_Int8_mf4",
                            sew=sew,
                            imm=imm,
                            policy=policy,
                            avl=avl,
                            preflight=policy == 0 and avl == 0 and sew == 8,
                        )
    full.close()
    pilot.close()
    return full.count, pilot.count


def prepare(out):
    out.mkdir(parents=True, exist_ok=True)
    count, pilot = paired_cases(out)
    sequences = shared.build_bundle(out)
    sequence_manifest = json.loads((out / "sequences.json").read_text())
    with (out / "sequences.tsv").open("w") as stream:
        for item in sequence_manifest:
            guards = item["all_guard_offsets"]
            if len(guards) not in {1, 2}:
                raise ValueError("unexpected guard count")
            stream.write(
                f"{item['word']} {item['offset']} {item['bytes']} {guards[0]} {guards[-1]}\n"
            )
    source = shared.controller_source()
    replacements = (
        (
            "void *probe_code, *probe_resume, *probe_guard;",
            "void *probe_code, *probe_resume, *probe_guard, *probe_guard_mf4;",
        ),
        (
            "struct Sequence { unsigned word; size_t offset, size, guard; };",
            "struct Sequence { unsigned word; size_t offset, size, guard, guard_mf4; };",
        ),
        (
            "pc == (uintptr_t)probe_guard &&",
            "(pc == (uintptr_t)probe_guard || pc == (uintptr_t)probe_guard_mf4) &&",
        ),
        ('"%x %zu %zu %zu"', '"%x %zu %zu %zu %zu"'),
        (
            "&sequences[sequence_count].guard) == 4",
            "&sequences[sequence_count].guard, &sequences[sequence_count].guard_mf4) == 5",
        ),
        ("seq.guard+4 > seq.size ||", "seq.guard+4 > seq.size || seq.guard_mf4+4 > seq.size ||"),
        (
            "probe_guard = (unsigned char *)probe_code+seq.guard;",
            "probe_guard = (unsigned char *)probe_code+seq.guard;\n            probe_guard_mf4 = (unsigned char *)probe_code+seq.guard_mf4;",
        ),
        ("probe_guard = NULL;", "probe_guard = NULL;\n            probe_guard_mf4 = NULL;"),
        (
            '        const char *result = "harness_failure";',
            '        if (translated && (current_record->before_csr[1] & 7) == 6) probe_guard = probe_guard_mf4;\n        const char *result = "harness_failure";',
        ),
    )
    for original, replacement in replacements:
        source = replace_checked(source, original, replacement)
    source = replace_checked(
        source,
        "pattern == 6 ? random >> 24",
        "(pattern == 6 || pattern == 12 || pattern == 13) ? random >> 24",
    )
    needle = "    if (pattern == 7 && kind == 6) {"
    source = replace_checked(
        source,
        needle,
        """    if (pattern == 8 || pattern == 9)
        memset(input_vectors, pattern == 8 ? 0x87 : 0x78, sizeof(input_vectors));
    if (pattern == 10 || pattern == 11) {
        memset(input_vectors+a*128, pattern == 10 ? 0x87 : 0x78, (family & 32) ? 256 : 128);
        memset(input_vectors+b*128, pattern == 10 ? 0x78 : 0x87, 128);
        const uint32_t values[] = {UINT32_C(0x7fffffff), UINT32_C(0x80000000),
            UINT32_C(0xffffffff), 0, 1, UINT32_C(0xfffffffe)};
        for (unsigned i=0; i<count*32; i++)
            memcpy(input_vectors+vd*128+i*4, &values[i%6], 4);
    }
    if (pattern == 12 || pattern == 13) {
        for (unsigned reg=0; reg<32; reg++)
            if (reg == a || reg == b || ((family & 32) && reg == a+1))
                memset(input_vectors+reg*128+32, pattern == 12 ? 0x12 : 0xed, 96);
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
    manifest = dict(
        cases=count,
        pilot_cases=pilot,
        single_instruction_sequences=sequences,
        production_sources={p: shared.digest(ROOT / p) for p in shared.SOURCE_FILES},
        generated_files={p: shared.digest(out / p) for p in generated},
    )
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


def analyze(out, prefix):
    directory = out / "pilot" if prefix == "pilot" else out
    counts, groups, per_form = Counter(), defaultdict(Counter), defaultdict(Counter)
    core, dest, csrs, restarts, m1 = (defaultdict(set) for _ in range(5))
    failures = []
    with (
        (directory / "cases.jsonl").open() as ms,
        (out / (prefix + "-native.jsonl")).open() as ns,
        (out / (prefix + "-translated.jsonl")).open() as ts,
        (out / (prefix + "-native.states")).open("rb") as nr,
        (out / (prefix + "-translated.states")).open("rb") as tr,
    ):
        for ml, nl, tl in zip_longest(ms, ns, ts):
            if ml is None or nl is None or tl is None:
                raise ValueError("pair count mismatch")
            m, n, t = json.loads(ml), json.loads(nl), json.loads(tl)
            counts["pairs"] += 1
            try:
                if any((x["index"], x["word"]) != (m["index"], m["word"]) for x in (n, t)):
                    raise ValueError("pair identity mismatch")
                if n["before_csr"] != t["before_csr"]:
                    raise ValueError("input CSR mismatch")
                before = [int(v, 16) for v in n["before_csr"]]
                code = before[1] & 7
                vill = bool(before[1] >> 63)
                if not vill:
                    if before[1] != int(m["requested_vtype"], 16):
                        raise ValueError("requested vtype not established")
                    maximum = (
                        1024 // m["sew"] if code == 0 else 256 // m["sew"] if code == 6 else None
                    )
                    if maximum is not None and before[0] != min(m["requested_avl"], maximum):
                        raise ValueError("requested VL not established")
                if before[2] != (m["requested_vstart"] & 1023) or before[3:] != [
                    m["requested_vcsr"],
                    m["requested_fcsr"],
                    128,
                ]:
                    raise ValueError("requested CSR state not established")
                is_i8 = m["form"] in {f.id for f in FORMS}
                legal = not vill and before[2] == 0 and (code == 0 or code == 6 and is_i8)
                expected = (
                    ("retired", "retired") if legal else ("SIGILL_at_probe", "rejected_at_guard")
                )
                if (n["result"], t["result"]) != expected:
                    raise ValueError(("unexpected outcome", expected, n["result"], t["result"]))
                for name, x in (("native", n), ("translated", t)):
                    if x["done"] != 1 or x["phase"] != 2 or x["wait_status"] != 0:
                        raise ValueError((name, "incomplete execution"))
                    if (
                        x["gpr_changes"] != "00000000"
                        or x["fpr_changes"] != "00000000"
                        or x["before_csr"] != x["after_csr"]
                    ):
                        raise ValueError((name, "scalar/CSR corruption"))
                    if not legal and (
                        x["vector_changes"] != "00000000"
                        or x["fault_pc"] != (x["probe_pc"] if name == "native" else x["guard_pc"])
                    ):
                        raise ValueError((name, "rejection location/state changed"))
                nraw = shared.observation_state(nr, n)
                traw = shared.observation_state(tr, t, nraw[0] if nraw else None)
                if (nraw is None) != (traw is None) or legal and nraw is None:
                    raise ValueError("missing raw state")
                if nraw is not None:
                    if nraw[1:] != traw[1:]:
                        differences = [
                            i for i, (a, b) in enumerate(zip(nraw[1], traw[1])) if a != b
                        ]
                        raise ValueError(
                            ("vector/FPR mismatch", len(differences), differences[:16])
                        )
                    if not legal and (nraw[1] != nraw[0] or traw[1] != traw[0]):
                        raise ValueError("rejected instruction changed raw vector state")
                    if legal and code == 6:
                        expected_vectors = mf4_model(m, nraw[0])
                        if expected_vectors != nraw[1]:
                            raise ValueError("mf4 native/target/model disagreement")
                    else:
                        low = m["vd"] * 128
                        high = (m["vd"] + BY_ID[m["form"]].destination_count) * 128
                        for name, state in (("native", nraw), ("translated", traw)):
                            if (
                                state[1][:low] != state[0][:low]
                                or state[1][high:] != state[0][high:]
                            ):
                                raise ValueError((name, "non-output vector changed"))
                    counts["full_raw_state_pairs"] += 1
                status = "retired" if legal else "rejected"
                counts[status + "_pairs"] += 1
                groups[m["axis"]]["matched"] += 1
                per_form[m["form"]][status] += 1
                if m["axis"] in {"mf4_reject_vstart", "mf4_vstart_WARL"}:
                    restarts[(m["form"], m["sew"], m["requested_avl"] == 0)].add(before[2])
                if m["axis"] == "m1_regression":
                    m1[(m["form"], m["sew"], m["policy"], m["vd"])].add(before[0])
                if legal and code == 6:
                    csrs[(m["form"], m["sew"])].add((before[3], before[4]))
                    if m["axis"] == "mf4_core_VL_policy":
                        core[(m["form"], m["sew"], m["policy"])].add(before[0])
                    if m["axis"] == "mf4_destination_VL_policy":
                        dest[(m["form"], m["sew"], m["policy"], m["vd"])].add(before[0])
            except ValueError as error:
                failures.append(
                    dict(index=m["index"], meta=m, native=n, translated=t, error=str(error))
                )
                groups[m["axis"]]["failed"] += 1
        if nr.read(1) or tr.read(1):
            raise ValueError("unreferenced raw state tail")
    manifest = json.loads((out / "manifest.json").read_text())
    if counts["pairs"] != manifest["pilot_cases" if prefix == "pilot" else "cases"]:
        raise ValueError("pair total differs from manifest")
    if any(shared.digest(out / p) != s for p, s in manifest["generated_files"].items()):
        raise ValueError("prepared artifacts changed")
    drift = [p for p, s in manifest["production_sources"].items() if shared.digest(ROOT / p) != s]
    core_rows = [
        dict(form=f, sew=s, policy=p, actual_VLs=sorted(v), complete=v == set(range(256 // s + 1)))
        for (f, s, p), v in sorted(core.items())
    ]
    dest_rows = [
        dict(
            form=f,
            sew=s,
            policy=p,
            vd=d,
            actual_VLs=sorted(v),
            complete=v == set(range(256 // s + 1)),
        )
        for (f, s, p, d), v in sorted(dest.items())
    ]
    restart_rows = [
        dict(
            form=f,
            sew=s,
            zero_AVL=z,
            actual_vstart_values=sorted(v),
            complete=v == set(range(1024)),
        )
        for (f, s, z), v in sorted(restarts.items())
    ]
    m1_rows = [
        dict(form=f, sew=s, policy=p, vd=d, actual_VLs=sorted(v), complete=v == {0, 1, 1024 // s})
        for (f, s, p, d), v in sorted(m1.items())
    ]
    if prefix == "full":
        if len(core_rows) != 256 or not all(x["complete"] for x in core_rows):
            raise ValueError("incomplete mf4 core actual VL coverage")
        if len(dest_rows) != 4096 or not all(x["complete"] for x in dest_rows):
            raise ValueError("incomplete mf4 destination actual VL coverage")
        if len(csrs) != 64 or any(
            {a for a, b in v} != set(range(8)) or {b for a, b in v} != set(range(160))
            for v in csrs.values()
        ):
            raise ValueError("incomplete mf4 CSR value coverage")
        if len(restart_rows) != 128 or not all(x["complete"] for x in restart_rows):
            raise ValueError("incomplete mf4 actual vstart coverage")
        if len(m1_rows) != 1536 or not all(x["complete"] for x in m1_rows):
            raise ValueError("incomplete m1 regression coverage")
    summary = dict(
        counts=counts,
        groups=groups,
        forms=per_form,
        failures=failures,
        production_source_drift=drift,
        core_actual_VL_policy_coverage=core_rows,
        destination_actual_VL_policy_coverage=dest_rows,
        canonical_actual_vstart_coverage=restart_rows,
        m1_regression_actual_VL_coverage=m1_rows,
        scope="mf4 16 Int8 forms plus m1 regression and defined rejection boundaries",
    )
    (out / (prefix + "-summary.json")).write_text(json.dumps(summary, indent=2) + "\n")
    print(
        json.dumps(
            dict(counts=counts, groups=groups, failures=len(failures), source_drift=drift), indent=2
        )
    )
    if failures or drift:
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "analyze"))
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--prefix", choices=("pilot", "full"), default="full")
    args = parser.parse_args()
    if args.action == "analyze":
        analyze(args.out, args.prefix)
    else:
        prepare(args.out)


if __name__ == "__main__":
    main()
