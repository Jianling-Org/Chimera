#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent A100 sparse integer model and native/translated validation."""

import argparse
from collections import Counter, defaultdict
from functools import lru_cache
from itertools import zip_longest
import json
from pathlib import Path
import struct
from probe_support import replace_checked

from encoding import forms
from cases import MAX_AVL, Writer
import probe_support as shared

ROOT = shared.ROOT
DEFAULT_OUT = Path(__file__).resolve().parent / "results/sparse"
FORMS = [form for form in forms() if form.family == "sp"]
BY_ID = {form.id: form for form in FORMS}
VALID_MASKS = (3, 5, 6, 9, 10, 12)


def sparse_initializer(source):
    needle = "    /* Leave alias cases untouched:"
    replacement = """    if (kind == 3 && pattern >= 32) {
        static const unsigned masks[] = {3, 5, 6, 9, 10, 12};
        uint32_t state = UINT32_C(0x92d68ca2) ^ (pattern * UINT32_C(0x9e3779b9));
        for (unsigned i=0; i<sizeof(input_vectors); i++) {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            input_vectors[i] = state >> 24;
        }
        for (unsigned i=0; i<128; i++) {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            unsigned lo = pattern == 34 ? state & 15 : masks[state % 6];
            unsigned hi = pattern == 34 ? (state >> 4) & 15 : masks[(state >> 8) % 6];
            input_vectors[aux*128+i] = lo | (hi << 4);
        }
    }
    /* Leave alias cases untouched:"""
    return replace_checked(source, needle, replacement)


def model(meta, initial):
    """Reconstruct logical sparse B positions against uncompressed A rows."""
    form = BY_ID[meta["form"]]
    bits = 8 if form.dtype == "i8" else 4
    depth = 256 // bits
    groups = depth // 4
    compressed = depth // 2
    signed_a = form.suffix in {"", "su"}
    signed_b = form.suffix in {"", "us"}

    def element(reg, index, signed):
        bit = index * bits
        value = initial[reg * 128 + bit // 8] >> (bit % 8) & ((1 << bits) - 1)
        return value - (1 << bits) if signed and value >= 1 << (bits - 1) else value

    result = bytearray(initial)
    for row in range(8):
        for column in range(8):
            offset = meta["vd"] * 128 + (row * 8 + column) * 4
            total = int.from_bytes(initial[offset : offset + 4], "little")
            for group in range(groups):
                nibble = column * groups + group
                mask_byte = meta["aux"] * 128 + meta["imm"] * (groups * 4) + nibble // 2
                mask = initial[mask_byte] >> (4 * (nibble % 2)) & 15
                positions = [i for i in range(4) if mask >> i & 1]
                if len(positions) != 2:
                    continue
                for packed, position in enumerate(positions):
                    total += element(
                        meta["vs1"], row * depth + 4 * group + position, signed_a
                    ) * element(meta["vs2"], column * compressed + 2 * group + packed, signed_b)
            result[offset : offset + 4] = (total & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(result)


@lru_cache(maxsize=512)
def cached_model(form, vd, a, b, aux, imm, initial):
    # VL/policy/CSR scans repeat identical operand bits. Cache only the scalar
    # prediction; every native and translated raw state is still compared.
    return model(dict(form=form, vd=vd, vs1=a, vs2=b, aux=aux, imm=imm), initial)


def valid_registers(form, vd, a, b, aux, imm):
    try:
        form.encode(vd=vd, vs1=a, vs2=b, aux=aux, imm=imm)
    except ValueError:
        return False
    return {vd, vd + 1}.isdisjoint({a, a + 1, b, aux})


def generate_cases(out):
    full, pilot = Writer(out), Writer(out / "pilot")

    def add(
        form,
        *,
        axis,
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
        pattern=32,
        dump=True,
        preflight=False,
    ):
        if not valid_registers(form, vd, a, b, aux, imm):
            raise ValueError((form.id, vd, a, b, aux, "native-illegal registers"))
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
            pattern=pattern,
            dump=dump,
        )
        full.add(form, **options)
        if preflight:
            pilot.add(form, **options)

    for form in FORMS:
        for imm in (range(4) if form.dtype == "i8" else range(2)):
            for aux in (0, 1):
                for sew in (8, 16, 32, 64):
                    maximum = 1024 // sew
                    for policy in (0, 64, 128, 192):
                        for avl in range(maximum + 1):
                            add(
                                form,
                                axis="core_VL_policy",
                                sew=sew,
                                imm=imm,
                                aux=aux,
                                avl=avl,
                                policy=policy,
                                preflight=policy == 0 and avl in {0, 1, maximum},
                            )
                    for axis in ("vd", "A", "B", "A_equals_B", "B_equals_A1"):
                        for value in range(32):
                            vd, a, b = (
                                (value, 4, 8)
                                if axis == "vd"
                                else (
                                    (16, value, 8)
                                    if axis == "A"
                                    else (
                                        (16, 4, value)
                                        if axis == "B"
                                        else (
                                            (16, value, value)
                                            if axis == "A_equals_B"
                                            else (16, value, value + 1)
                                        )
                                    )
                                )
                            )
                            if valid_registers(form, vd, a, b, aux, imm):
                                add(
                                    form,
                                    axis="register_" + axis,
                                    sew=sew,
                                    imm=imm,
                                    aux=aux,
                                    vd=vd,
                                    a=a,
                                    b=b,
                                )
                    tuples = {(vd, 0, 1) for vd in range(2, 32, 2)}
                    tuples |= {
                        (16, 4, 8),
                        (2, 0, 8),
                        (16, 4, 0),
                        (16, 4, 1),
                        (16, 4, 4),
                        (16, 4, 5),
                        (16, 0, 0),
                        (16, 0, 1),
                        (2, 0, 1),
                        (16, 30, 31),
                        (2, 30, 31),
                    }
                    for vd, a, b in sorted(tuples):
                        if not valid_registers(form, vd, a, b, aux, imm):
                            continue
                        for pattern in (0, 1, 3, 4, 5, 6, 32, 33, 34, 35, 48, 49):
                            add(
                                form,
                                axis="data_aliases",
                                sew=sew,
                                imm=imm,
                                aux=aux,
                                vd=vd,
                                a=a,
                                b=b,
                                pattern=pattern,
                                preflight=pattern in {32, 34, 48, 49} and vd in {2, 30},
                            )
                    for vcsr in range(8):
                        for frm in range(5):
                            for flags in (0, 31):
                                add(
                                    form,
                                    axis="CSR",
                                    sew=sew,
                                    imm=imm,
                                    aux=aux,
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
                                aux=aux,
                                vcsr=(frm + flags) % 8,
                                fcsr=(frm << 5) | flags,
                            )
                for nibble in range(16):
                    add(
                        form,
                        axis="all_masks",
                        sew=32,
                        imm=imm,
                        aux=aux,
                        pattern=16 + nibble,
                        preflight=True,
                    )
                for sew in (8, 16, 32, 64):
                    for code in range(1, 8):
                        for avl in (0, MAX_AVL):
                            add(
                                form,
                                axis="reject_LMUL",
                                sew=sew,
                                imm=imm,
                                aux=aux,
                                lmul=code,
                                avl=avl,
                                dump=False,
                                preflight=code == 6 and sew == 8,
                            )
                    for avl in (0, MAX_AVL):
                        starts = range(1, 1024) if imm == 0 and aux == 0 else (1, 8, 32, 128, 1023)
                        for start in starts:
                            add(
                                form,
                                axis="reject_vstart",
                                sew=sew,
                                imm=imm,
                                aux=aux,
                                avl=avl,
                                start=start,
                                dump=start in {1, 1023},
                                preflight=start == 1 and sew == 8,
                            )
                        for start in (1024, MAX_AVL):
                            add(
                                form,
                                axis="vstart_WARL",
                                sew=sew,
                                imm=imm,
                                aux=aux,
                                avl=avl,
                                start=start,
                            )
    full.close()
    pilot.close()
    return full.count, pilot.count


def prepare(out):
    out.mkdir(parents=True, exist_ok=True)
    count, pilot = generate_cases(out)
    sequences = shared.build_bundle(out)
    source = sparse_initializer(shared.controller_source())
    needle = "    if (kind == 3 && pattern >= 32) {"
    # Overflow seeds leave all sparse control nibbles valid, while C crosses
    # both signed and unsigned Int32 boundaries. Aliased roles stay coupled.
    replacement = """    if (kind == 3 && (pattern == 48 || pattern == 49)) {
        memset(input_vectors, pattern == 48 ? 0x87 : 0x78, sizeof(input_vectors));
        static const uint32_t accumulators[] = {0x7fffffffu, 0x80000000u, 0xffffffffu, 0, 1, 0xfffffffeu};
        for (unsigned i=0; i<64; i++) memcpy(input_vectors+vd*128+i*4, &accumulators[i%6], 4);
        memset(input_vectors+aux*128, pattern == 48 ? 0x63 : 0x9c, 128);
    }
    if (kind == 3 && pattern >= 32 && pattern < 48) {"""
    (out / "paired_probe.c").write_text(replace_checked(source, needle, replacement))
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
    counts, groups, by_form = Counter(), defaultdict(Counter), defaultdict(Counter)
    core, csrs, masks, restarts, destinations = (defaultdict(set) for _ in range(5))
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
            meta, native, target = json.loads(ml), json.loads(nl), json.loads(tl)
            counts["pairs"] += 1
            try:
                if any(
                    (x["index"], x["word"]) != (meta["index"], meta["word"])
                    for x in (native, target)
                ):
                    raise ValueError("pair identity mismatch")
                if native["before_csr"] != target["before_csr"]:
                    raise ValueError("input CSR mismatch")
                before = [int(x, 16) for x in native["before_csr"]]
                vill = bool(before[1] >> 63)
                code = before[1] & 7
                if not vill:
                    if before[1] != int(meta["requested_vtype"], 16):
                        raise ValueError("requested vtype not established")
                    numerator, denominator = (1 << code, 1) if code <= 3 else (1, 1 << (8 - code))
                    maximum = 1024 * numerator // (meta["sew"] * denominator)
                    if before[0] != min(meta["requested_avl"], maximum):
                        raise ValueError("requested VL not established")
                if before[2] != meta["requested_vstart"] & 1023 or before[3:] != [
                    meta["requested_vcsr"],
                    meta["requested_fcsr"],
                    128,
                ]:
                    raise ValueError("requested CSR state not established")
                legal = not vill and code == 0 and before[2] == 0
                expected = (
                    ("retired", "retired") if legal else ("SIGILL_at_probe", "rejected_at_guard")
                )
                if (native["result"], target["result"]) != expected:
                    raise ValueError(
                        ("unexpected result", expected, native["result"], target["result"])
                    )
                for name, obs in (("native", native), ("target", target)):
                    if obs["done"] != 1 or obs["phase"] != 2 or obs["wait_status"] != 0:
                        raise ValueError((name, "incomplete probe"))
                    if (
                        obs["gpr_changes"] != "00000000"
                        or obs["fpr_changes"] != "00000000"
                        or obs["before_csr"] != obs["after_csr"]
                    ):
                        raise ValueError((name, "GPR/FPR/CSR changed"))
                    if not legal and (
                        obs["vector_changes"] != "00000000"
                        or obs["fault_pc"]
                        != (obs["probe_pc"] if name == "native" else obs["guard_pc"])
                    ):
                        raise ValueError((name, "rejection state/location"))
                a = shared.observation_state(nr, native)
                b = shared.observation_state(tr, target, a[0] if a else None)
                if (a is None) != (b is None) or legal and a is None:
                    raise ValueError("missing complete raw state")
                if a:
                    if a[1:] != b[1:]:
                        raise ValueError(
                            ("native/RVV state differs", sum(x != y for x, y in zip(a[1], b[1])))
                        )
                    if (
                        legal
                        and cached_model(
                            meta["form"],
                            meta["vd"],
                            meta["vs1"],
                            meta["vs2"],
                            meta["aux"],
                            meta["imm"],
                            a[0],
                        )
                        != a[1]
                    ):
                        raise ValueError("independent sparse model mismatch")
                    if not legal and (a[0] != a[1] or b[0] != b[1]):
                        raise ValueError("rejected raw vector state changed")
                    counts["full_raw_state_pairs"] += 1
                status = "retired" if legal else "rejected"
                counts[status + "_pairs"] += 1
                by_form[meta["form"]][status] += 1
                groups[meta["axis"]]["matched"] += 1
                if meta["axis"] == "core_VL_policy":
                    core[(meta["form"], meta["sew"], meta["imm"], meta["aux"], meta["policy"])].add(
                        before[0]
                    )
                if legal:
                    csrs[(meta["form"], meta["sew"], meta["imm"], meta["aux"])].add(
                        (before[3], before[4])
                    )
                    destinations[meta["form"]].add(meta["vd"])
                if meta["axis"] == "all_masks":
                    masks[(meta["form"], meta["imm"], meta["aux"])].add(meta["pattern"] - 16)
                if (
                    meta["axis"] in {"reject_vstart", "vstart_WARL"}
                    and meta["imm"] == 0
                    and meta["aux"] == 0
                ):
                    restarts[(meta["form"], meta["sew"], meta["requested_avl"] == 0)].add(before[2])
            except ValueError as error:
                failures.append(
                    dict(
                        index=meta["index"],
                        meta=meta,
                        native=native,
                        target=target,
                        error=str(error),
                    )
                )
                groups[meta["axis"]]["failed"] += 1
        if nr.read(1) or tr.read(1):
            raise ValueError("unreferenced raw state tail")
    manifest = json.loads((out / "manifest.json").read_text())
    if counts["pairs"] != manifest["pilot_cases" if prefix == "pilot" else "cases"]:
        raise ValueError("prepared/executed count mismatch")
    if any(shared.digest(out / p) != h for p, h in manifest["generated_files"].items()):
        raise ValueError("prepared input artifact changed")
    drift = [p for p, h in manifest["production_sources"].items() if shared.digest(ROOT / p) != h]
    coverage = [
        dict(
            form=f,
            sew=s,
            imm=i,
            aux=a,
            policy=p,
            actual_VLs=sorted(v),
            complete=v == set(range(1024 // s + 1)),
        )
        for (f, s, i, a, p), v in sorted(core.items())
    ]
    if prefix == "full":
        if len(coverage) != 768 or not all(x["complete"] for x in coverage):
            raise ValueError("incomplete core actual VL coverage")
        if len(csrs) != 192 or any(
            {a for a, b in v} != set(range(8)) or {b for a, b in v} != set(range(160))
            for v in csrs.values()
        ):
            raise ValueError("incomplete scalar CSR value coverage")
        if len(masks) != 48 or any(v != set(range(16)) for v in masks.values()):
            raise ValueError("incomplete sparse mask coverage")
        if len(restarts) != 64 or any(v != set(range(1024)) for v in restarts.values()):
            raise ValueError("incomplete actual restart coverage")
        if any(v != set(range(2, 32, 2)) for v in destinations.values()):
            raise ValueError("incomplete valid destination coverage")
    report = dict(
        counts=counts,
        groups=groups,
        forms=by_form,
        failures=failures,
        production_source_drift=drift,
        core_actual_VL_policy_coverage=coverage,
        canonical_actual_vstart_coverage=[
            dict(form=f, sew=s, zero_AVL=z, values=sorted(v)) for (f, s, z), v in restarts.items()
        ],
        scope="eight sparse forms, native-legal m1, independent reconstruction oracle; reserved Int4 segments excluded",
    )
    (out / (prefix + "-summary.json")).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(counts=counts, failures=len(failures), source_drift=drift), indent=2))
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
