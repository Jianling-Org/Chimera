#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Native HP versus explicitly declared FP16 single-instruction lowering."""

import argparse
from collections import Counter, defaultdict
from itertools import zip_longest
import json
from pathlib import Path
import struct

from encoding import forms
from cases import Writer, MAX_AVL
from probe_support import initial_vectors, replace_checked
from floating_reference import reference_vectors
import probe_support as shared

ROOT = shared.ROOT
DEFAULT_OUT = Path(__file__).resolve().parent / "results/hp"
FORMS = [f for f in forms() if f.family == "hp"]
BY_ID = {f.id: f for f in FORMS}
BASE = bytes(initial_vectors())


def valid(vd, a, b, aux):
    return vd not in {a, b, aux}


def vector_input(form, vd, a, b, aux, imm, pattern, block):
    raw = bytearray(BASE)
    if pattern in {"scale_bits", "C_bits"}:
        depth = 32 if form.dtype == "i4" else 16
        payload = bytearray(128)
        if pattern == "scale_bits":
            for row in range(8):
                pos = row * depth
                payload[pos // 2 if form.dtype == "i4" else pos] = 1
        raw[a * 128 : a * 128 + 128] = payload
        raw[b * 128 : b * 128 + 128] = bytes([0x11 if form.dtype == "i4" else 1]) * 128
    elif pattern == "zero":
        raw[a * 128 : a * 128 + 128] = bytes(128)
        raw[b * 128 : b * 128 + 128] = bytes(128)
    else:
        value = {"ones": 1, "ff": 255, "80": 128, "87": 0x87, "78": 0x78}.get(pattern)
        if value is not None:
            raw[a * 128 : a * 128 + 128] = bytes([value]) * 128
            raw[b * 128 : b * 128 + 128] = bytes([value]) * 128
    scales = [0x2400 + i * 7 for i in range(64)]
    accumulators = [0x3000 + i * 5 for i in range(64)]
    if pattern in {"zero", "ones", "ff", "80", "87", "78"}:
        scales = [0x3C00] * 64
        accumulators = [0] * 64
    specials = {
        "qnan": (0x7E55, 0),
        "snan": (0x7C01, 0),
        "scale_subnormal": (1, 0),
        "C_subnormal": (0x3C00, 1),
        "overflow": (0x7BFF, 0x7BFF),
        "negative_zero": (0x8000, 0x8000),
    }
    if pattern in specials:
        scale, c = specials[pattern]
        scales = [scale] * 64
        accumulators = [c] * 64
    if pattern == "scale_bits":
        accumulators = [0] * 64
        for col in range(8):
            scales[imm * 8 + col] = block * 8 + col
    if pattern == "C_bits":
        scales = [0x3C00] * 64
        accumulators = list(range(block * 64, block * 64 + 64))
    raw[aux * 128 : aux * 128 + 128] = b"".join(struct.pack("<H", x) for x in scales)
    raw[vd * 128 : vd * 128 + 128] = b"".join(struct.pack("<H", x) for x in accumulators)
    return bytes(raw)


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    writer, pilot = Writer(out), Writer(out / "pilot")
    input_cache = {}
    with (
        (out / "inputs.bin").open("wb") as inputs,
        (out / "pilot/inputs.bin").open("wb") as pilot_inputs,
    ):

        def add(
            form,
            axis,
            *,
            sew=8,
            imm=0,
            aux=0,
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
            if not valid(vd, a, b, aux):
                raise ValueError((form.id, vd, a, b, aux))
            options = dict(
                axis=axis,
                sew=sew,
                imm=imm,
                aux=aux,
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
            key = (form.id, vd, a, b, aux, imm, pattern, block)
            raw = input_cache.get(key)
            if raw is None:
                raw = vector_input(form, vd, a, b, aux, imm, pattern, block)
                if pattern not in {"scale_bits", "C_bits"}:
                    input_cache[key] = raw
            writer.add(form, **options)
            inputs.write(raw)
            if preflight:
                pilot.add(form, **options)
                pilot_inputs.write(raw)

        for form in FORMS:
            for imm in form.immediates:
                for aux in (0, 1):
                    for sew in (8, 16, 32, 64):
                        maximum = 1024 // sew
                        for policy in (0, 64, 128, 192):
                            for avl in range(maximum + 1):
                                add(
                                    form,
                                    "core_VL_policy",
                                    sew=sew,
                                    imm=imm,
                                    aux=aux,
                                    policy=policy,
                                    avl=avl,
                                    preflight=policy == 0 and avl in {0, maximum},
                                )
                        for pattern in (
                            "zero",
                            "ones",
                            "ff",
                            "80",
                            "87",
                            "78",
                            "qnan",
                            "snan",
                            "scale_subnormal",
                            "C_subnormal",
                            "overflow",
                            "negative_zero",
                        ):
                            add(
                                form,
                                "data_classes",
                                sew=sew,
                                imm=imm,
                                aux=aux,
                                pattern=pattern,
                                preflight=sew == 8
                                and pattern in {"snan", "scale_subnormal", "overflow"},
                            )
                        add(form, "selector_flags", sew=sew, imm=imm, aux=aux, vcsr=7, fcsr=0x9F)
            for sew in (8, 16, 32, 64):
                for vd in range(32):
                    aux = 1 if vd == 0 else 0
                    a = 4 if vd == 2 else 2
                    b = 12 if vd == 8 else 8
                    add(
                        form,
                        "register_destination",
                        sew=sew,
                        vd=vd,
                        a=a,
                        b=b,
                        aux=aux,
                        preflight=sew == 8 and vd in {0, 1, 2, 31},
                    )
                for axis in ("A", "B", "A_equals_B"):
                    for value in range(32):
                        a, b = (
                            (value, 8)
                            if axis == "A"
                            else (4, value) if axis == "B" else (value, value)
                        )
                        if valid(16, a, b, 0):
                            add(form, "register_" + axis, sew=sew, a=a, b=b)
                for aux in (0, 1):
                    for a, b in ((aux, 8), (4, aux), (aux, aux), (31, 31), (0, 1), (1, 0)):
                        if valid(16, a, b, aux):
                            add(form, "aux_alias", sew=sew, a=a, b=b, aux=aux, preflight=sew == 8)
                for vc in range(8):
                    for frm in range(5):
                        for flags in (0, 31):
                            add(form, "CSR_vcsr", sew=sew, vcsr=vc, fcsr=frm << 5 | flags)
                for frm in range(5):
                    for flags in range(1, 31):
                        add(
                            form,
                            "CSR_fflags",
                            sew=sew,
                            vcsr=(frm + flags) % 8,
                            fcsr=frm << 5 | flags,
                        )
                for lm in range(1, 8):
                    for avl in (0, MAX_AVL):
                        add(
                            form,
                            "reject_LMUL",
                            sew=sew,
                            lmul=lm,
                            avl=avl,
                            dump=False,
                            preflight=sew == 8 and lm == 6,
                        )
                for start in (1, 8, 16, 32, 64, 128, 511, 1023):
                    for avl in (0, MAX_AVL):
                        add(
                            form,
                            "reject_vstart",
                            sew=sew,
                            start=start,
                            avl=avl,
                            dump=start == 1,
                            preflight=sew == 8 and start == 1,
                        )
                for start in (1024, MAX_AVL):
                    for avl in (0, MAX_AVL):
                        add(form, "vstart_WARL", sew=sew, start=start, avl=avl)
        for name in ("vmadot_hp_i8", "vmadotu_hp_i4"):
            form = BY_ID[name]
            for block in range(8192):
                add(
                    form,
                    "all_scale_bits",
                    sew=32,
                    pattern="scale_bits",
                    block=block,
                    preflight=block in {0, 128, 3968, 8191},
                )
            for block in range(1024):
                add(
                    form,
                    "all_C_bits",
                    sew=32,
                    pattern="C_bits",
                    block=block,
                    preflight=block in {0, 16, 496, 1023},
                )
    writer.close()
    pilot.close()
    (out / "count.json").write_text(
        json.dumps(
            {
                "cases": writer.count,
                "pilot_cases": pilot.count,
                "source_format": "fp16",
                "BF16_native_validated": False,
            },
            indent=2,
        )
        + "\n"
    )
    print("generated", writer.count, "pilot", pilot.count)


def build(out, source_format, cpu):
    count = json.loads((out / "count.json").read_text())
    sequences = shared.build_bundle(out, float_format=source_format, march="rv64gcv_zvfh_zvfbfmin")
    source = shared.controller_source()
    needle = "if (argc != 7) return 2;"
    source = replace_checked(
        source,
        needle,
        'if (argc != 8) return 2;\n    FILE *inputs = fopen(argv[7], "rb");\n    if (!inputs) return 30;',
    )
    needle = "        prepare(pattern, vd, count, a, b, aux, family);"
    source = replace_checked(
        source,
        needle,
        needle
        + "\n        if (fseeko(inputs, (off_t)index*4096, SEEK_SET) || fread(input_vectors, 1, 4096, inputs) != 4096) return 31;",
    )
    source = replace_checked(source, "sched_getcpu() != 8", f"sched_getcpu() != {cpu}")
    (out / "paired_probe.c").write_text(source)
    (out / "runner.S").write_text(shared.runner_assembly())
    names = (
        "cases.tsv",
        "cases.jsonl",
        "inputs.bin",
        "translated.S",
        "translated.bin",
        "sequences.tsv",
        "paired_probe.c",
        "runner.S",
    )
    manifest = {
        **count,
        "source_format": source_format,
        "target_cpu": cpu,
        "single_instruction_sequences": sequences,
        "production_sources": {n: shared.digest(ROOT / n) for n in shared.SOURCE_FILES},
        "generated_files": {n: shared.digest(out / n) for n in names},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("built", sequences)


def analyze(out, prefix, family="hp"):
    folder = out / "pilot" if prefix == "pilot" else out
    count = Counter()
    groups = defaultdict(Counter)
    per_form = defaultdict(Counter)
    coverage = defaultdict(set)
    csrs = defaultdict(set)
    scale_bits = defaultdict(set)
    C_bits = defaultdict(set)
    destinations = defaultdict(set)
    failures = []
    reference_cache = {}
    with (
        (folder / "cases.jsonl").open() as ms,
        (out / (prefix + "-native.jsonl")).open() as ns,
        (out / (prefix + "-translated.jsonl")).open() as ts,
        (out / (prefix + "-native.states")).open("rb") as nr,
        (out / (prefix + "-translated.states")).open("rb") as tr,
    ):
        for ml, nl, tl in zip_longest(ms, ns, ts):
            if ml is None or nl is None or tl is None:
                raise ValueError("case count mismatch")
            meta, native, target = json.loads(ml), json.loads(nl), json.loads(tl)
            count["pairs"] += 1
            try:
                if any(
                    (x["index"], x["word"]) != (meta["index"], meta["word"])
                    for x in (native, target)
                ):
                    raise ValueError("case identity mismatch")
                if native["before_csr"] != target["before_csr"]:
                    raise ValueError("input CSR mismatch")
                before = [int(x, 16) for x in native["before_csr"]]
                vill = bool(before[1] >> 63)
                if not vill and before[1] != int(meta["requested_vtype"], 16):
                    raise ValueError("requested type not established")
                if not vill:
                    code = before[1] & 7
                    num, den = (1 << code, 1) if code <= 3 else (1, 1 << (8 - code))
                    if before[0] != min(meta["requested_avl"], 1024 * num // (meta["sew"] * den)):
                        raise ValueError("requested VL not established")
                if before[2] != (meta["requested_vstart"] & 1023) or before[3:] != [
                    meta["requested_vcsr"],
                    meta["requested_fcsr"],
                    128,
                ]:
                    raise ValueError("requested scalar CSR not established")
                legal = not vill and before[1] & 7 == 0 and before[2] == 0
                expected = (
                    ("retired", "retired") if legal else ("SIGILL_at_probe", "rejected_at_guard")
                )
                if (native["result"], target["result"]) != expected:
                    raise ValueError(
                        ("unexpected outcome", expected, native["result"], target["result"])
                    )
                for name, row in (("native", native), ("target", target)):
                    after = [int(x, 16) for x in row["after_csr"]]
                    if (
                        row["done"] != 1
                        or row["phase"] != 2
                        or row["wait_status"] != 0
                        or row["gpr_changes"] != "00000000"
                        or row["fpr_changes"] != "00000000"
                    ):
                        raise ValueError((name, "scalar state or completion"))
                    if (
                        after[:4] != before[:4]
                        or after[5] != 128
                        or after[4] & ~31 != before[4] & ~31
                    ):
                        raise ValueError((name, "configuration CSR changed"))
                    if not legal and (
                        after != before
                        or row["vector_changes"] != "00000000"
                        or row["fault_pc"]
                        != (row["probe_pc"] if name == "native" else row["guard_pc"])
                    ):
                        raise ValueError((name, "rejection state/PC"))
                n = shared.observation_state(nr, native)
                t = shared.observation_state(tr, target, n[0] if n else None)
                if (n is None) != (t is None) or legal and n is None:
                    raise ValueError("missing successful raw state")
                if n is not None:
                    if n[1:] != t[1:]:
                        raise ValueError("native/target vector or FPR mismatch")
                    if legal:
                        key = (
                            meta["form"],
                            meta["vd"],
                            meta["vs1"],
                            meta["vs2"],
                            meta["aux"],
                            meta["imm"],
                            n[0],
                        )
                        expected_reference = reference_cache.get(key)
                        if expected_reference is None:
                            expected_reference = reference_vectors(meta, n[0], source_format="fp16")
                            reference_cache[key] = expected_reference
                        predicted, flags = expected_reference
                        if predicted != n[1]:
                            raise ValueError("native/target/reference vector mismatch")
                        wanted = before[4] | flags
                        if (
                            int(native["after_csr"][4], 16) != wanted
                            or int(target["after_csr"][4], 16) != wanted
                        ):
                            raise ValueError(
                                (
                                    "fflags mismatch",
                                    wanted,
                                    native["after_csr"][4],
                                    target["after_csr"][4],
                                )
                            )
                    elif n[1] != n[0] or t[1] != t[0]:
                        raise ValueError("rejected raw vectors changed")
                    count["full_raw_state_pairs"] += 1
                if legal:
                    destinations[meta["form"]].add(meta["vd"])
                    if meta["axis"] == "core_VL_policy":
                        if before[0] != meta["requested_avl"]:
                            raise ValueError("core VL not established")
                        coverage[
                            (meta["form"], meta["sew"], meta["imm"], meta["aux"], meta["policy"])
                        ].add(before[0])
                    csrs[(meta["form"], meta["sew"])].add((before[3], before[4]))
                    if meta["axis"] == "all_scale_bits":
                        start = meta["aux"] * 128 + meta["imm"] * 16
                        scale_bits[meta["form"]].update(struct.unpack_from("<8H", n[0], start))
                    if meta["axis"] == "all_C_bits":
                        C_bits[meta["form"]].update(
                            struct.unpack_from("<64H", n[0], meta["vd"] * 128)
                        )
                status = "retired" if legal else "rejected"
                count[status + "_pairs"] += 1
                groups[meta["axis"]]["matched"] += 1
                per_form[meta["form"]][status] += 1
            except ValueError as error:
                failures.append(
                    {
                        "index": meta["index"],
                        "meta": meta,
                        "native": native,
                        "target": target,
                        "error": str(error),
                    }
                )
                groups[meta["axis"]]["failed"] += 1
        if nr.read(1) or tr.read(1):
            raise ValueError("unreferenced state tail")
    manifest = json.loads((out / "manifest.json").read_text())
    if count["pairs"] != manifest["pilot_cases" if prefix == "pilot" else "cases"]:
        raise ValueError("prepared/executed count mismatch")
    drift = [n for n, h in manifest["production_sources"].items() if shared.digest(ROOT / n) != h]
    if any(shared.digest(out / n) != h for n, h in manifest["generated_files"].items()):
        raise ValueError("prepared inputs changed")
    complete = [
        dict(
            form=f,
            sew=s,
            imm=i,
            aux=a,
            policy=p,
            actual_VLs=sorted(v),
            complete=v == set(range(1024 // s + 1)),
        )
        for (f, s, i, a, p), v in sorted(coverage.items())
    ]
    if prefix == "full" and (
        len(complete) != (2048 if family == "hp" else 64)
        or not all(x["complete"] for x in complete)
    ):
        raise ValueError("incomplete actual VL coverage")
    if prefix == "full" and (
        len(csrs) != (32 if family == "hp" else 16)
        or any(
            {a for a, b in v} != set(range(8)) or {b for a, b in v} != set(range(160))
            for v in csrs.values()
        )
    ):
        raise ValueError("incomplete CSR coverage")
    wanted_destinations = set(range(32)) if family == "hp" else set(range(0, 32, 2))
    if prefix == "full" and (
        len(destinations) != (8 if family == "hp" else 4)
        or any(v != wanted_destinations for v in destinations.values())
    ):
        raise ValueError("incomplete destination register coverage")
    if (
        prefix == "full"
        and family == "hp"
        and (
            len(scale_bits) != 2
            or len(C_bits) != 2
            or any(v != set(range(65536)) for v in [*scale_bits.values(), *C_bits.values()])
        )
    ):
        raise ValueError("incomplete HP 16-bit payload coverage")
    result = dict(
        counts=count,
        groups=groups,
        forms=per_form,
        failures=failures,
        production_source_drift=drift,
        core_actual_VL_coverage=complete,
        exhaustive_scale_patterns={k: len(v) for k, v in scale_bits.items()},
        exhaustive_C_patterns={k: len(v) for k, v in C_bits.items()},
        destination_registers={k: sorted(v) for k, v in destinations.items()},
        source_format="fp16",
        BF16_native_validated=False,
        scope="native HP / current single-instruction RVV / independent integer oracle",
    )
    (out / (prefix + "-summary.json")).write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps(
            {"counts": count, "groups": groups, "failures": len(failures), "drift": drift}, indent=2
        )
    )
    if failures or drift:
        raise SystemExit(1)


def analyze_target(out, prefix, family="hp"):
    """Compare BF16 target execution with the oracle, without a native claim."""
    folder = out / "pilot" if prefix == "pilot" else out
    manifest = json.loads((out / "manifest.json").read_text())
    source_format = manifest["source_format"]
    counts = Counter()
    groups = defaultdict(Counter)
    failures = []
    cache = {}
    coverage = defaultdict(set)
    scale_bits = defaultdict(set)
    C_bits = defaultdict(set)
    with (
        (folder / "cases.jsonl").open() as metas,
        (out / (prefix + "-target.jsonl")).open() as observations,
        (out / (prefix + "-target.states")).open("rb") as states,
        (folder / "inputs.bin").open("rb") as inputs,
    ):
        for ml, ol in zip_longest(metas, observations):
            if ml is None or ol is None:
                raise ValueError("target case count mismatch")
            m, o = json.loads(ml), json.loads(ol)
            counts["executions"] += 1
            try:
                if (m["index"], m["word"]) != (o["index"], o["word"]):
                    raise ValueError("case identity mismatch")
                before = [int(x, 16) for x in o["before_csr"]]
                after = [int(x, 16) for x in o["after_csr"]]
                vill = bool(before[1] >> 63)
                if not vill and before[1] != int(m["requested_vtype"], 16):
                    raise ValueError("requested type not established")
                if not vill:
                    code = before[1] & 7
                    num, den = (1 << code, 1) if code <= 3 else (1, 1 << (8 - code))
                    if before[0] != min(m["requested_avl"], 1024 * num // (m["sew"] * den)):
                        raise ValueError("requested VL not established")
                if before[2] != (m["requested_vstart"] & 1023) or before[3:] != [
                    m["requested_vcsr"],
                    m["requested_fcsr"],
                    128,
                ]:
                    raise ValueError("requested CSR not established")
                legal = not vill and before[1] & 7 == 0 and before[2] == 0
                if o["result"] != ("retired" if legal else "rejected_at_guard"):
                    raise ValueError("unexpected outcome")
                if (
                    o["done"] != 1
                    or o["phase"] != 2
                    or o["wait_status"] != 0
                    or o["gpr_changes"] != "00000000"
                    or o["fpr_changes"] != "00000000"
                ):
                    raise ValueError("completion/scalar state")
                if after[:4] != before[:4] or after[5] != 128 or after[4] & ~31 != before[4] & ~31:
                    raise ValueError("configuration CSR changed")
                if not legal and (
                    after != before
                    or o["vector_changes"] != "00000000"
                    or o["fault_pc"] != o["guard_pc"]
                ):
                    raise ValueError("rejected state/PC changed")
                raw = shared.observation_state(states, o)
                if legal and raw is None:
                    raise ValueError("missing successful raw")
                if raw is not None:
                    inputs.seek(m["index"] * 4096)
                    if inputs.read(4096) != raw[0]:
                        raise ValueError("requested input differs")
                    if legal:
                        key = (m["form"], m["vd"], m["vs1"], m["vs2"], m["aux"], m["imm"], raw[0])
                        expected = cache.get(key)
                        if expected is None:
                            expected = reference_vectors(m, raw[0], source_format=source_format)
                            cache[key] = expected
                        if expected[0] != raw[1] or after[4] != before[4] | expected[1]:
                            raise ValueError("target/oracle vector or flags mismatch")
                    elif raw[1] != raw[0]:
                        raise ValueError("rejected raw changed")
                    counts["raw_states"] += 1
                if legal and m["axis"] == "core_VL_policy":
                    coverage[(m["form"], m["sew"], m["imm"], m["aux"], m["policy"])].add(before[0])
                if legal and m["axis"] == "all_scale_bits":
                    scale_bits[m["form"]].update(
                        struct.unpack_from("<8H", raw[0], m["aux"] * 128 + m["imm"] * 16)
                    )
                if legal and m["axis"] == "all_C_bits":
                    C_bits[m["form"]].update(struct.unpack_from("<64H", raw[0], m["vd"] * 128))
                counts["retired" if legal else "rejected"] += 1
                groups[m["axis"]]["matched"] += 1
            except ValueError as error:
                failures.append(
                    {"index": m["index"], "meta": m, "observation": o, "error": str(error)}
                )
                groups[m["axis"]]["failed"] += 1
        if states.read(1):
            raise ValueError("unused raw records")
    if counts["executions"] != manifest["pilot_cases" if prefix == "pilot" else "cases"]:
        raise ValueError("prepared count mismatch")
    if prefix == "full" and (
        len(coverage) != (2048 if family == "hp" else 64)
        or any(v != set(range(1024 // k[1] + 1)) for k, v in coverage.items())
    ):
        raise ValueError("incomplete target VL coverage")
    if (
        prefix == "full"
        and family == "hp"
        and (
            len(scale_bits) != 2
            or len(C_bits) != 2
            or any(v != set(range(65536)) for v in [*scale_bits.values(), *C_bits.values()])
        )
    ):
        raise ValueError("incomplete target scale/C patterns")
    drift = [n for n, h in manifest["production_sources"].items() if shared.digest(ROOT / n) != h]
    if any(shared.digest(out / n) != h for n, h in manifest["generated_files"].items()):
        raise ValueError("prepared target inputs changed")
    result = {
        "counts": counts,
        "groups": groups,
        "failures": failures,
        "production_source_drift": drift,
        "source_format": source_format,
        "native_IME_executed": False,
        "scope": "A100 standard RVV target versus independent integer oracle only",
        "complete_core_VL_profiles": len(coverage),
        "exhaustive_scale_patterns": {k: len(v) for k, v in scale_bits.items()},
        "exhaustive_C_patterns": {k: len(v) for k, v in C_bits.items()},
    }
    (out / (prefix + "-target-summary.json")).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"counts": counts, "failures": len(failures), "drift": drift}, indent=2))
    if failures or drift:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "build", "analyze", "analyze-target"))
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--prefix", choices=("pilot", "full"), default="full")
    parser.add_argument("--format", choices=("fp16", "bf16"))
    parser.add_argument("--cpu", type=int, choices=(8, 9), default=9)
    args = parser.parse_args()
    if args.action == "generate":
        generate(args.out)
    elif args.action == "build":
        if args.format is None:
            parser.error("build requires --format")
        build(args.out, args.format, args.cpu)
    elif args.action == "analyze-target":
        analyze_target(args.out, args.prefix)
    else:
        analyze(args.out, args.prefix)
