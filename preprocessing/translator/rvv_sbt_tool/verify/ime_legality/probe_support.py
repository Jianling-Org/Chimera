# SPDX-License-Identifier: Apache-2.0
"""Shared native probe generation, sequence builds and raw-state records."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
from ime_sbt_rvv import translate_assembly
from assembly import generate as runner_assembly
from encoding import check_goldens, forms

SOURCE_FILES = (
    "ime_sbt_rvv.py",
    *(str(path.relative_to(ROOT))
      for path in sorted((ROOT / "src/riscv/extensions/spacemit_ime").glob("*.py"))),
)


def replace_checked(source, old, new, *, expected_count=1):
    count = source.count(old)
    if count != expected_count:
        raise ValueError(
            f"controller patch expected {expected_count} occurrences of {old!r}, found {count}"
        )
    return source.replace(old, new)


def require_tool(name):
    candidate = os.environ.get("IME_GCC", name) if name == "riscv64-elf-gcc" else name
    executable = shutil.which(candidate)
    if executable is None:
        raise FileNotFoundError(f"required RISC-V tool is not executable: {candidate}")
    return executable


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def initial_vectors():
    value = 0x92D68CA2
    raw = bytearray(4096)
    for i in range(4096):
        value ^= value << 13 & 0xFFFFFFFF
        value ^= value >> 17
        value ^= value << 5 & 0xFFFFFFFF
        raw[i] = value >> 24
    return raw


def build_bundle(out, *, float_format=None, march="rv64gcv"):
    check_goldens()
    unique = {}
    inventory = {form.id: form for form in forms()}
    with (out / "cases.jsonl").open() as stream:
        for line in stream:
            meta = json.loads(line)
            unique.setdefault(meta["word"], meta)
    original = [".option norvc", ".option norelax", ".text"]
    named = []
    for index, (word, meta) in enumerate(sorted(unique.items())):
        name = f"narrow_sequence_{index}"
        original += [
            f".globl {name}",
            f".type {name},@function",
            f"{name}:",
            meta["assembly"],
            "ret",
            f".size {name},.-{name}",
        ]
        named.append((word, name))
    source = out / "translated.S"
    source.write_text(translate_assembly("\n".join(original) + "\n", float_format=float_format))
    cc = require_tool("riscv64-elf-gcc")
    linker = require_tool("riscv64-elf-ld")
    objcopy = require_tool("riscv64-elf-objcopy")
    nm = require_tool("riscv64-elf-nm")
    subprocess.run(
        [str(cc), "-march=" + march, "-c", str(source), "-o", str(out / "translated.o")], check=True
    )
    subprocess.run(
        [
            linker,
            "-Ttext",
            "0",
            "--entry",
            named[0][1],
            str(out / "translated.o"),
            "-o",
            str(out / "translated.elf"),
        ],
        check=True,
    )
    subprocess.run(
        [
            objcopy,
            "-O",
            "binary",
            "--only-section=.text",
            str(out / "translated.elf"),
            str(out / "translated.bin"),
        ],
        check=True,
    )
    symbols = subprocess.check_output(
        [nm, "-S", "--defined-only", str(out / "translated.elf")], text=True
    )
    (out / "translated.symbols").write_text(symbols)
    sizes = {
        parts[3]: (int(parts[0], 16), int(parts[1], 16))
        for line in symbols.splitlines()
        if len(parts := line.split()) == 4
    }
    blob = (out / "translated.bin").read_bytes()
    rows, manifest = [], []
    for word, name in named:
        offset, size = sizes[name]
        sequence = blob[offset : offset + size]
        if size >= 16384 or sequence[-4:] != bytes.fromhex("67800000"):
            raise ValueError((name, "sequence size/return"))
        guards = [i for i in range(0, size, 4) if sequence[i : i + 4] == bytes.fromhex("731000c0")]
        form = inventory[unique[word]["form"]]
        dual_mode = form.family in {"base", "slide"} and form.dtype == "i8"
        if len(guards) != (2 if dual_mode else 1):
            raise ValueError((name, "exact guard identification", guards))
        # Legacy m1 controllers use the first guard. mf4 controllers select
        # the second from this explicit list using the actual incoming vtype.
        rows.append(f"{word} {offset} {size} {guards[0]}\n")
        manifest.append(
            dict(
                word=word,
                symbol=name,
                offset=offset,
                bytes=size,
                guard_offset=guards[0],
                all_guard_offsets=guards,
                sha256=hashlib.sha256(sequence).hexdigest(),
            )
        )
    (out / "sequences.tsv").write_text("".join(rows))
    (out / "sequences.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return len(rows)


def controller_source():
    source = (ROOT / "verify/ime_legality/probe.c").read_text()
    source = replace_checked(
        source,
        "void *probe_code, *probe_resume;",
        """void *probe_code, *probe_resume, *probe_guard;
static unsigned active_word;
struct Sequence { unsigned word; size_t offset, size, guard; };""",
    )
    source = replace_checked(
        source,
        "if (pc != (uintptr_t)probe_code) _exit(64 + signal);",
        """if (pc != (uintptr_t)probe_code &&
        !(signal == SIGILL && pc == (uintptr_t)probe_guard &&
          *(const uint32_t *)pc == UINT32_C(0xc0001073))) _exit(64 + signal);""",
    )
    source = replace_checked(
        source,
        "    if (kind == 4 || kind == 5) {",
        """    if (pattern == 7 && kind == 6) {
        unsigned sew = 8u << ((configuration.vtype >> 3) & 7);
        unsigned bits = active_word & (1u << 29) ? 2*sew : 8;
        if (bits <= 64) {
            unsigned target = active_word & (1u << 29) ? sew : 4;
            uint64_t edge = UINT64_C(1) << (target-1);
            uint64_t values[] = {0, 1, edge-2, edge-1, edge, edge+1,
                UINT64_C(0)-edge-1, UINT64_C(0)-edge, UINT64_C(0)-edge+1,
                UINT64_MAX, UINT64_C(1) << (bits-1), (UINT64_C(1) << (bits-1))-1};
            unsigned bytes = bits/8;
            for (unsigned r=0; r<32; r++) for (unsigned i=0; i<128; i+=bytes) {
                uint64_t value = values[(r+i/bytes)%12];
                memcpy(input_vectors+r*128+i, &value, bytes);
            }
        }
    }
    if (kind == 4 || kind == 5) {""",
    )
    source = replace_checked(
        source,
        "if (argc != 4) return 2;",
        """if (argc != 7) return 2;
    int translated = atoi(argv[6]);
    FILE *bundle = fopen(argv[4], "rb"), *table = fopen(argv[5], "r");
    if (!bundle || !table || fseek(bundle, 0, SEEK_END)) return 20;
    long bundle_size = ftell(bundle);
    if (bundle_size < 4 || fseek(bundle, 0, SEEK_SET)) return 21;
    unsigned char *code = malloc((size_t)bundle_size);
    if (!code || fread(code, 1, (size_t)bundle_size, bundle) != (size_t)bundle_size || fclose(bundle)) return 22;
    struct Sequence sequences[8192];
    size_t sequence_count=0;
    while (sequence_count < 8192 && fscanf(table, "%x %zu %zu %zu", &sequences[sequence_count].word,
            &sequences[sequence_count].offset, &sequences[sequence_count].size,
            &sequences[sequence_count].guard) == 4) sequence_count++;
    if (ferror(table) || fclose(table) || !sequence_count || sequence_count == 8192) return 23;
    size_t current_size=8;""",
    )
    source = replace_checked(
        source, "probe_code = mmap(NULL, 4096,", "probe_code = mmap(NULL, 16384,"
    )
    source = replace_checked(source, "probe_code, 4096,", "probe_code, 16384,", expected_count=2)
    source = replace_checked(
        source, "        prepare(pattern,", "        active_word = word;\n        prepare(pattern,"
    )
    old = """        ((uint32_t *)probe_code)[0] = word;
        ((uint32_t *)probe_code)[1] = 0x00008067; /* ret, also the exact trap resume slot */"""
    source = replace_checked(
        source,
        old,
        """        if (translated) {
            size_t which=0;
            while (which < sequence_count && sequences[which].word != word) which++;
            if (which == sequence_count) return 24;
            struct Sequence seq = sequences[which];
            if (seq.size < 4 || seq.size >= 16384 || seq.guard+4 > seq.size ||
                seq.offset+seq.size > (size_t)bundle_size) return 25;
            memcpy(probe_code, code+seq.offset, seq.size);
            current_size = seq.size;
            probe_guard = (unsigned char *)probe_code+seq.guard;
        } else {
            ((uint32_t *)probe_code)[0] = word;
            ((uint32_t *)probe_code)[1] = 0x00008067;
            current_size = 8;
            probe_guard = NULL;
        }
        probe_resume = (unsigned char *)probe_code+current_size-4;""",
    )
    source = replace_checked(
        source, "(unsigned char *)probe_code+8);", "(unsigned char *)probe_code+current_size);"
    )
    source = replace_checked(
        source,
        'current_record->signal == SIGILL ? "SIGILL_at_probe" :',
        'current_record->signal == SIGILL ? (translated && current_record->fault_pc == (uintptr_t)probe_guard ? "rejected_at_guard" : "SIGILL_at_probe") :',
    )
    source = replace_checked(
        source,
        '        puts("]}");',
        '        printf("],\\"guard_pc\\":\\"%llx\\",\\"sequence_bytes\\":%zu}\\n", (unsigned long long)(uintptr_t)probe_guard, current_size);',
    )
    return source


def observation_state(stream, row, initial=None):
    if row["state_offset"] < 0:
        return None
    if row["state_offset"] != stream.tell():
        raise ValueError("nonsequential state record")
    data = stream.read(row["state_size"])
    if len(data) != 9344 or len(data) != row["state_size"]:
        raise ValueError("incomplete state record")
    inp, record = data[:4096], data[4096:]
    if initial is not None and inp != initial:
        raise ValueError("native/translated initial vectors differ")
    if record[:256] != record[256:512] or record[512:768] != record[768:1024]:
        raise ValueError("raw GPR/FPR corruption")
    before = struct.unpack_from("<6Q", record, 1024)
    after = struct.unpack_from("<6Q", record, 1072)
    if before != tuple(int(x, 16) for x in row["before_csr"]) or after != tuple(
        int(x, 16) for x in row["after_csr"]
    ):
        raise ValueError("raw CSR/JSON disagreement")
    return inp, record[1120:5216], record[512:768]
