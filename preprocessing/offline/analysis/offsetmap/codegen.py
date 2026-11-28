"""Generate variant-namespaced Offset-map ABI v1/v2 address maps."""

from __future__ import annotations

import json
import gzip
from pathlib import Path
import re

OFFSET_MAP_ABI_VERSION = 1
OFFSET_MAP_ALIASES_ABI_VERSION = 2


def _read_lines(path):
    path = Path(path)
    if not path.exists() and Path(str(path) + ".gz").is_file():
        path = Path(str(path) + ".gz")
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="ignore") as source:
        yield from source


def parse_asm_source(path: str | Path, translator_format) -> dict[str, int]:
    label_pattern = re.compile(translator_format.label_pattern)
    target_pattern = re.compile(
        re.escape(translator_format.target_label_prefix) + r"([0-9a-fA-F]+)"
    )
    translated_to_original: dict[str, int] = {}
    pending_translated: str | None = None

    for line in _read_lines(path):
        match = label_pattern.match(line)
        if match is None:
            continue
        label = match.group(1)
        if label.endswith(translator_format.entry_label_suffix):
            pending_translated = label
            continue
        target = target_pattern.fullmatch(label)
        if target is not None and pending_translated is not None:
            translated_to_original[pending_translated] = int(target.group(1), 16)
            pending_translated = None

    return translated_to_original


def parse_translated_dump(
    path: str | Path,
    translated_to_original: dict[str, int],
    translator_format,
    disassembly_format,
) -> dict[int, int]:
    dump_label_pattern = re.compile(disassembly_format.dump_label_pattern)
    target_pattern = re.compile(
        re.escape(translator_format.target_label_prefix) + r"([0-9a-fA-F]+)"
    )
    mapping: dict[int, int] = {}
    for line in _read_lines(path):
        match = dump_label_pattern.search(line)
        if match is None:
            continue
        translated_address = int(match.group(1), 16)
        label = match.group(2)
        branch_target = target_pattern.fullmatch(label)
        if branch_target is not None:
            mapping[int(branch_target.group(1), 16)] = translated_address
        elif (
            label.endswith(translator_format.entry_label_suffix)
            and label in translated_to_original
        ):
            mapping.setdefault(translated_to_original[label], translated_address)
    return mapping


def parse_translated_aliases(path, translated_to_original, translator_format,
                             disassembly_format, mapping) -> dict[int, int]:
    """Retain additional instruction boundaries without changing reentry targets."""
    labels = re.compile(disassembly_format.dump_label_pattern)
    prefixes = translator_format.reverse_alias_prefixes
    pattern = re.compile("(?:" + "|".join(map(re.escape, prefixes)) + r")([0-9a-fA-F]+)") if prefixes else None
    aliases = {}
    for line in _read_lines(path):
        match = labels.search(line)
        if match is None:
            continue
        target, label = int(match.group(1), 16), match.group(2)
        alias = pattern.fullmatch(label) if pattern else None
        original = int(alias.group(1), 16) if alias else translated_to_original.get(label)
        if original is None:
            continue
        if original not in mapping:
            raise ValueError(f"reverse alias has no canonical entry: {label}")
        if target != mapping[original]:
            if target in aliases and aliases[target] != original:
                raise ValueError(f"conflicting reverse alias at {target:#x}")
            aliases[target] = original
    return aliases


def _reverse_entries(mapping, reverse_aliases):
    reverse = {}
    for original, target in mapping.items():
        if target in reverse and reverse[target] != original:
            raise ValueError(f"conflicting canonical entries at {target:#x}")
        reverse[target] = original
    for target, original in (reverse_aliases or {}).items():
        if original not in mapping:
            raise ValueError(f"reverse alias has no canonical entry: {original:#x}")
        if target in reverse and reverse[target] != original:
            raise ValueError(f"conflicting reverse alias at {target:#x}")
        reverse[target] = original
    return sorted(reverse.items())


def export_asm(
    mapping: dict[int, int],
    output_path: str | Path,
    module_name: str,
    *,
    emitter=None,
    reverse_aliases=None,
) -> int:
    """Emit an offset-map table through the target-selected emitter."""
    symbol = _safe_symbol(module_name)
    prefix = f"chimera_{symbol}"
    forward = sorted(mapping.items())
    reverse = _reverse_entries(mapping, reverse_aliases)
    abi = OFFSET_MAP_ALIASES_ABI_VERSION if reverse_aliases else OFFSET_MAP_ABI_VERSION
    if emitter is None or not callable(getattr(emitter, "emit_u64_table", None)):
        raise RuntimeError(
            "offset-map artifact emitter capability is required"
        )
    selected = emitter
    selected.emit_u64_table(output_path, (
        (f"{prefix}_offset_map_abi", ((abi,),)),
        (f"{prefix}_forward_entries", (
            (original, translated) for original, translated in forward
        )),
        (f"{prefix}_forward_count", ((len(forward),),)),
        (f"{prefix}_reverse_entries", (
            (translated, original) for translated, original in reverse
        )),
        (f"{prefix}_reverse_count", ((len(reverse),),)),
    ))
    return abi


def export_json(mapping: dict[int, int], output_path: str | Path, *, reverse_aliases=None) -> None:
    # Match the existing indented JSON byte for byte without retaining a
    # second object graph and a whole-document string for large programs.
    if reverse_aliases:
        _reverse_entries(mapping, reverse_aliases)
    abi = OFFSET_MAP_ALIASES_ABI_VERSION if reverse_aliases else OFFSET_MAP_ABI_VERSION
    with Path(output_path).open("w", encoding="utf-8") as output:
        output.write('{\n  "format": "chimera-offset-map-v' + str(abi) + '",\n  "entries": [')
        count = 0
        for original in sorted(mapping):
            translated = mapping[original]
            row = {"original": original, "original_hex": hex(original),
                   "translated": translated, "translated_hex": hex(translated)}
            output.write(",\n" if count else "\n")
            output.write("\n".join("    " + line for line in
                json.dumps(row, ensure_ascii=False, indent=2).splitlines()))
            count += 1
        output.write("\n  ]" if count else "]")
        if reverse_aliases:
            output.write(',\n  "reverse_aliases": [')
            for index, (target, original) in enumerate(sorted(reverse_aliases.items())):
                output.write(",\n" if index else "\n")
                row = {"translated": target, "original": original}
                output.write("\n".join("    " + line for line in
                    json.dumps(row, indent=2).splitlines()))
            output.write("\n  ]")
        output.write("\n}\n")


def _safe_symbol(name: str) -> str:
    return "".join(character if character.isalnum() else "_" for character in name)
