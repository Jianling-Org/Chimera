from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from chimera.preprocess.offline.analysis.offsetmap import OFFSET_MAP_ABI_VERSION
from chimera.preprocess.offline.analysis.offsetmap.codegen import (
    export_asm,
    parse_asm_source,
    parse_translated_dump,
    parse_translated_aliases,
    export_json,
)
from chimera.preprocess.offline.analysis.arch.riscv.rvv import RvvArtifactEmitter
from chimera.preprocess.offline.analysis.toolchain.objdump import LinuxObjdump
from chimera.preprocess.offline.analysis.toolchain.translator import ExternalTranslator


class OffsetMapArtifactTests(unittest.TestCase):
    def test_cold_entries_remain_canonical_and_warm_entries_are_reverse_aliases(self):
        import json
        fmt = ExternalTranslator(python="python").format
        disassembly = LinuxObjdump("objdump").parse_format
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, dump = root / "source.S", root / "source.dump"
            source.write_text("f_translated:\nchimera_rvv1024_warm_10:\n"
                              "chimera_rvv1024_warm_14:\nbranch_j_target_10:\nbranch_j_target_14:\n")
            dump.write_text("1000 <f_translated>:\n1004 <chimera_rvv1024_warm_10>:\n"
                            "1040 <chimera_rvv1024_warm_14>:\n1100 <branch_j_target_10>:\n"
                            "1200 <branch_j_target_14>:\n")
            labels = parse_asm_source(source, fmt)
            mapping = parse_translated_dump(dump, labels, fmt, disassembly)
            aliases = parse_translated_aliases(dump, labels, fmt, disassembly, mapping)
            self.assertEqual(mapping, {0x10: 0x1100, 0x14: 0x1200})
            self.assertEqual(aliases, {0x1000: 0x10, 0x1004: 0x10, 0x1040: 0x14})
            abi = export_asm(mapping, root / "map.S", "main", emitter=RvvArtifactEmitter(),
                             reverse_aliases=aliases)
            self.assertEqual(abi, 2)
            text = (root / "map.S").read_text()
            self.assertRegex(text, r"chimera_main_forward_count:\s*\.dword\s+0x0*2")
            self.assertRegex(text, r"chimera_main_reverse_count:\s*\.dword\s+0x0*5")
            export_json(mapping, root / "map.json", reverse_aliases=aliases)
            document = json.loads((root / "map.json").read_text())
            self.assertEqual(document["format"], "chimera-offset-map-v2")
            self.assertEqual(len(document["reverse_aliases"]), 3)
            from chimera.runtime.manifest import ArtifactRecord
            from chimera.runtime.validate.capabilities import verify_offset_map_json, CapabilityVerificationError
            artifact = ArtifactRecord("map", "variant", "main", "offset-map", "json", 2,
                                      frozenset(), "map.json", "0" * 64)
            verify_offset_map_json(root / "map.json", artifact, None, None)
            export_json(mapping, root / "v1.json")
            with self.assertRaises(CapabilityVerificationError):
                verify_offset_map_json(root / "v1.json", artifact, None, None)
            for bad in ({0x1000: 0x18}, {0x1100: 0x14}):
                with self.assertRaises(ValueError):
                    export_asm(mapping, root / "bad.S", "main", emitter=RvvArtifactEmitter(),
                               reverse_aliases=bad)

    def test_both_rvv_directions_keep_reverse_only_warm_aliases(self):
        with tempfile.TemporaryDirectory() as temporary:
            dump = Path(temporary) / "both.dump"
            dump.write_text("1000 <chimera_rvv256_warm_10>:\n"
                            "1040 <chimera_rvv1024_warm_14>:\n"
                            "1100 <branch_j_target_10>:\n"
                            "1200 <branch_j_target_14>:\n")
            fmt = ExternalTranslator(python="python").format
            disassembly = LinuxObjdump("objdump").parse_format
            mapping = parse_translated_dump(dump, {}, fmt, disassembly)
            aliases = parse_translated_aliases(dump, {}, fmt, disassembly, mapping)
            self.assertEqual(mapping, {0x10: 0x1100, 0x14: 0x1200})
            self.assertEqual(aliases, {0x1000: 0x10, 0x1040: 0x14})

    def test_offset_map_parser_accepts_translator_emitted_dollar_symbols(self) -> None:
        symbols = {
            "_ZN3$_08__invokeEPK17riscv_subset_list": 0x2BD6A,
            "_ZN3$_18__invokeEPK17riscv_subset_list": 0x2BDAE,
            "_ZN3$_28__invokeEPK17riscv_subset_list": 0x2BDE4,
            "_ZZN29cpp_auto_suppress_diagnosticsC1EP10cpp_readerEN3$_08__invokeES1_20cpp_diagnostic_level18cpp_warning_reasonP13rich_locationPKcPPv": 0x6ECEA,
        }
        symbols[".leading_component"] = 0x70010
        symbols["$leading_component"] = 0x70020
        translator_format = ExternalTranslator(python="python").format
        disassembly_format = LinuxObjdump("objdump").parse_format

        with tempfile.TemporaryDirectory() as temporary:
            assembly = Path(temporary) / "translated.S"
            dump = Path(temporary) / "translated.dump"
            assembly.write_text(
                "\n".join(
                    line
                    for symbol, address in symbols.items()
                    for line in (
                        f"{symbol}_translated:",
                        f"branch_j_target_{address:x}:",
                    )
                ) + "\nordinary_translated: # entry comment\n"
                "branch_j_target_70000:\n"
                "bad+name_translated:\nbranch_j_target_70030:\n"
                "bad'quoted_translated:\nbranch_j_target_70040:\n"
                "bad:colon_translated:\nbranch_j_target_70050:\n",
                encoding="utf-8",
            )
            labels = parse_asm_source(assembly, translator_format)

            # GNU objdump may print the entry symbol at the address shared with
            # branch_j_target instead of printing the target alias.
            dump.write_text(
                "\n".join(
                    f"{translated:x} <{symbol}_translated>:"
                    for index, (symbol, _) in enumerate(
                        list(symbols.items())[:4]
                    )
                    for translated in (0x1000 + index * 0x20,)
                ) + "\n2000 <branch_j_target_70000>:\n",
                encoding="utf-8",
            )
            mapping = parse_translated_dump(
                dump, labels, translator_format, disassembly_format
            )

        expected_labels = {
            f"{symbol}_translated": address
            for symbol, address in symbols.items()
        }
        expected_labels["ordinary_translated"] = 0x70000
        self.assertEqual(expected_labels, labels)
        self.assertEqual(
            {
                original: 0x1000 + index * 0x20
                for index, original in enumerate(list(symbols.values())[:4])
            }
            | {0x70000: 0x2000},
            mapping,
        )

    def test_export_asm_requires_an_explicit_emitter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "main.maps.S"
            with self.assertRaisesRegex(RuntimeError, "artifact emitter"):
                export_asm({0x30: 0x10}, output, "main")

    def test_offset_map_assembly_uses_capability_specific_abi_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "main.maps.S"

            export_asm(
                {0x30: 0x10}, output, "main_vlen1024_to_vlen256",
                emitter=RvvArtifactEmitter(),
            )

            text = output.read_text(encoding="utf-8")
        self.assertEqual(OFFSET_MAP_ABI_VERSION, 1)
        self.assertIn(
            "chimera_main_vlen1024_to_vlen256_offset_map_abi", text
        )
        self.assertNotIn("metadata_abi", text)


if __name__ == "__main__":
    unittest.main()
