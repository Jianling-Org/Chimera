# SPDX-License-Identifier: Apache-2.0
"""Public-input regressions for OCR frontend and control-flow findings."""

import re
import shutil
import subprocess

import pytest

import rvv_sbt
import rvv_sbt_rvv
import rvv_sbt_rvv1024
from test_control_flow_review_fixes import _execute
from riscv.frontend.model import CFGEdgeKind, RVFunction, RVInstruction, RVProgram, compute_program_fingerprint
from riscv.frontend.parser import AsmParser
from riscv.frontend.text_index import TextProgramIndex
from riscv.extensions.rvv.translation.pipeline import analyze_program


def _program(source):
    return RVProgram(functions=[RVFunction("probe", 0, AsmParser().parse_string(source))])


def _assemble_link(tmp_path, source):
    assembler = shutil.which("riscv64-elf-as")
    linker = shutil.which("riscv64-elf-ld")
    if not assembler or not linker:
        pytest.skip("requires RISC-V assembler and linker")
    assembly, obj, elf = [tmp_path / name for name in ("probe.S", "probe.o", "probe.elf")]
    assembly.write_text(source)
    subprocess.run([assembler, "-march=rv64gcv", "-mabi=lp64d", "-o", str(obj), str(assembly)],
                   check=True, capture_output=True, text=True)
    subprocess.run([linker, "-Ttext=0x80000000", "-e", "probe_translated", "-o", str(elf), str(obj)],
                   check=True, capture_output=True, text=True)
    return elf


_RUNTIME_STUB = """
.text
query_original_translated_map:
    mv a0, a1
    ret
"""


@pytest.mark.parametrize("branch", ["bgt a0,a1,1f", "ble a0,a1,1f", "bgtu a0,a1,1f",
                                   "bleu a0,a1,1f", "c.beqz a0,1f", "c.bnez a0,1f"])
def test_branch_aliases_keep_taken_edge_and_unknown_vtype(branch):
    program = _program(branch + "\nvsetivli zero,4,e32,m1,tu,mu\n1:\nvadd.vv v8,v16,v24")
    analysis = analyze_program(program)
    assert any(edge.kind is CFGEdgeKind.CONDITIONAL_BRANCH and edge.target_address == 8
               for edge in program.functions[0].cfg.edges_for_source(0))
    assert analysis.for_function(0).at(8).vtype_unknown


def test_compressed_call_invalidates_vtype_and_has_call_edge():
    program = _program("vsetivli zero,4,e32,m1,tu,mu\nc.jalr t0\nvadd.vv v8,v16,v24")
    analysis = analyze_program(program)
    assert analysis.for_function(0).at(8).vtype_unknown
    assert any(edge.kind is CFGEdgeKind.INDIRECT_CALL
               for edge in program.functions[0].cfg.edges_for_source(4))
    assert analysis.structure.call_graph.edge_for_call(4) is not None


def test_compressed_call_program_emission_remaps_the_target():
    output = rvv_sbt.translate_program(_program("c.jalr t0\nebreak\n"))
    assert "c.jalr target remap" in output
    assert "query_original_translated_map@plt" in output


def test_compressed_call_keeps_read_only_callee_saved_register_constant():
    program = _program("li s0,16\nc.jalr s0\nvsetvli zero,s0,e32,m1,tu,mu\nvadd.vv v8,v16,v24")
    analysis = analyze_program(program)
    assert analysis.for_function(0).at(12).definite_vtype.avl.value == 16


@pytest.mark.parametrize("source", [
    "li s0,16\ncall s0,external\nvsetvli zero,s0,e32,m1,tu,mu\nvadd.vv v8,v16,v24",
    "li t1,16\ncall zero,1f\n1:\nvsetvli zero,t1,e32,m1,tu,mu\nvadd.vv v8,v16,v24",
])
def test_call_written_registers_cannot_supply_a_stale_avl(source):
    program = _program(source)
    analysis = analyze_program(program)
    assert analysis.for_function(0).at(12).definite_vtype.avl.value is None


@pytest.mark.parametrize("translator", [rvv_sbt, rvv_sbt_rvv, rvv_sbt_rvv1024])
@pytest.mark.parametrize("opcode,operands", [("VADD.VV", "v8,v16,v24"),
                                            ("VSETIVLI", "zero,4,e32,m1,tu,mu"),
                                            ("CSRW", "vstart,a0")])
def test_uppercase_opcode_matches_lowercase_for_parser_and_ir(translator, opcode, operands):
    def emit(instruction):
        return translator.translate([instruction], init_vtype="sew=32,lmul=1", raw=True)
    parsed = AsmParser().parse_string(f"{opcode} {operands}")[0]
    direct = RVInstruction(0, opcode, operands, operands=operands.split(","))
    lower = AsmParser().parse_string(f"{opcode.lower()} {operands}")[0]
    assert emit(parsed) == emit(lower)
    assert emit(direct) == emit(lower)


def test_mnemonic_normalization_preserves_symbols_and_raw_encoding():
    insn = AsmParser().parse_string("0: 000000ef JAL ra, 4 <MixedCase>\n")[0]
    assert insn.opcode == "jal"
    assert insn.target_symbol == "MixedCase"
    assert insn.raw_bytes_hex == "000000ef"
    assert "JAL" in insn.raw_line


def test_inline_labels_and_aliases_preserve_instruction_and_targets():
    inline = AsmParser().parse_string("beqz a0,.Lone\n.Lone: .Ltwo: addi a0,a0,1 # comment\n")
    separate = AsmParser().parse_string("beqz a0,.Lone\n.Lone:\n.Ltwo:\naddi a0,a0,1\n")
    assert [(i.opcode, i.operands, i.labels) for i in inline] == [
        (i.opcode, i.operands, i.labels) for i in separate]
    assert set(inline[1].labels) == {".Lone", ".Ltwo"}
    index = TextProgramIndex.build(RVProgram(functions=[RVFunction("probe", 0, inline)]))
    assert index.label_to_address[".Lone"] == index.label_to_address[".Ltwo"] == 4


@pytest.mark.parametrize("label", ["1", "face"])
def test_inline_add_is_not_misread_as_objdump_bytes(tmp_path, label):
    inline = AsmParser().parse_string(f"{label}: add a0,a0,a1\nret\n")
    separate = AsmParser().parse_string(f"{label}:\nadd a0,a0,a1\nret\n")
    assert [(i.address, i.opcode, i.operands, i.labels, i.raw_bytes_hex) for i in inline] == [
        (i.address, i.opcode, i.operands, i.labels, i.raw_bytes_hex) for i in separate]
    fragment = rvv_sbt.translate(inline, func_name="probe_translated", raw=False)
    _assemble_link(tmp_path, fragment)
    program = RVProgram(functions=[RVFunction("probe", 0, inline)])
    _assemble_link(tmp_path, rvv_sbt.translate_program(program) + _RUNTIME_STUB)


@pytest.mark.parametrize("encoding", ["8082", "00008067", "00000000001f", "000000000000003f"])
def test_objdump_encoding_lengths_keep_inline_aliases(encoding):
    source = f"1: .Lalias: 0: {encoding} ret\n"
    flat = AsmParser().parse_string(source)
    program = AsmParser().parse_string_program("0000 <probe>:\n" + source)
    for instructions in (flat, program.functions[0].instructions):
        assert len(instructions) == 1
        insn = instructions[0]
        assert insn.address == 0
        assert insn.opcode == "ret"
        assert {"1", ".Lalias"}.issubset(insn.labels)
        assert insn.raw_bytes_hex == encoding
        assert insn.raw_bytes == bytes.fromhex(encoding)


@pytest.mark.parametrize("translator", [rvv_sbt, rvv_sbt_rvv, rvv_sbt_rvv1024])
def test_aliases_survive_public_fragment_and_program_emission(tmp_path, translator):
    source = "beqz a0,.Lone\n.Lone:\n.Ltwo: ret\n"
    program = _program(source)
    fragment = translator.translate(program.functions[0].instructions, raw=True)
    assert ".Lone:" in fragment and ".Ltwo:" in fragment
    output = translator.translate_program(program)
    _assemble_link(tmp_path, output + _RUNTIME_STUB)


def test_objdump_aliases_remain_attached_to_same_instruction():
    program = AsmParser().parse_string_program(
        "0000 <probe>:\n0: 00000013 nop\n0004 <.Lone>:\n0004 <.Ltwo>:\n4: 00008067 ret\n")
    insn = program.functions[0].instructions[1]
    assert set(insn.labels) == {".Lone", ".Ltwo"}
    assert program.global_labels[".Lone"] == program.global_labels[".Ltwo"] == 4


def test_label_aliases_are_part_of_the_program_fingerprint():
    program = _program(".Lone:\n.Ltwo:\nret\n")
    before = compute_program_fingerprint(program)
    program.functions[0].instructions[0].label_aliases = (".Lchanged",)
    assert compute_program_fingerprint(program) != before


def test_trailing_unbound_labels_do_not_relabel_the_previous_instruction():
    instructions = AsmParser().parse_string(".Lbody: ret\n.Lend:\n.Lalias:\n")
    assert len(instructions) == 1
    assert instructions[0].labels == (".Lbody",)


@pytest.mark.parametrize("translator", [rvv_sbt, rvv_sbt_rvv, rvv_sbt_rvv1024])
def test_numeric_labels_never_replace_immediates_and_alias_branches_link(tmp_path, translator):
    program = _program("li a0,1\nli a1,2\nbgt a0,a1,1f\naddi a0,a0,1\n1:\n2:\nc.bnez a0,2b\nret\n")
    output = translator.translate_program(program)
    assert re.search(r"li\s+a0, 1\b", output)
    assert re.search(r"addi\s+a0, a0, 1\b", output)
    assert re.search(r"bgt\s+a0, a1, branch_j_target_10", output)
    _assemble_link(tmp_path, output + _RUNTIME_STUB)


def test_call_explicit_link_register_preserved_with_resolved_target(tmp_path):
    caller = RVFunction("probe", 0, AsmParser().parse_string("call t0,callee\nebreak\n"))
    callee = RVFunction("callee", 16, [RVInstruction(16, "jalr", "zero,0(t0)", ["zero", "0(t0)"])])
    program = RVProgram(functions=[caller, callee])
    analysis = analyze_program(program)
    edge = analysis.structure.call_graph.edge_for_call(0)
    assert edge.target_function_start == 16
    output = rvv_sbt.translate_program(program)
    assert re.search(r"call\s+t0, callee_translated", output)
    elf = _assemble_link(tmp_path, output + _RUNTIME_STUB)
    objdump = shutil.which("riscv64-elf-objdump")
    assert objdump
    dump = subprocess.run([objdump, "-d", str(elf)], check=True, capture_output=True, text=True).stdout
    assert re.search(r"(?:jal\s+t0,|jalr\s+t0,)", dump)


def test_call_explicit_link_register_preserved_for_plt_target(tmp_path):
    output = rvv_sbt.translate_program(_program("call t0,callee@plt\nebreak\n"))
    assert "jalr    t0, 0(t1)" in output
    _assemble_link(tmp_path, output + _RUNTIME_STUB + "\ncallee:\n    jr t0\n")


def test_call_zero_is_a_no_link_jump_without_fallthrough(tmp_path):
    program = _program("call x0,1f\nli a0,99\n1:\nebreak\n")
    analyze_program(program)
    assert program.functions[0].instructions[0].successors == (8,)
    edges = program.functions[0].cfg.edges_for_source(0)
    assert len(edges) == 1 and edges[0].kind is CFGEdgeKind.UNCONDITIONAL_JUMP
    output = rvv_sbt.translate_program(program)
    assert re.search(r"call\s+x0, branch_j_target_8", output)
    elf = _assemble_link(tmp_path, ".option norelax\n" + output)
    dump = subprocess.run([shutil.which("riscv64-elf-objdump"), "-d", "-M", "no-aliases", str(elf)],
                          check=True, capture_output=True, text=True).stdout
    assert re.search(r"\bjalr\s+zero,\d+\(t1\)", dump)


@pytest.mark.parametrize("translated", [False, True], ids=["source", "translated"])
def test_alias_branches_and_same_address_numeric_labels_execute(tmp_path, translated):
    source = """
    li a0,2
    li a1,1
    li t2,0
    bgt a0,a1,1f
    li t2,99
1:
2:  addi a0,a0,-1
    addi t2,t2,1
    c.bnez a0,2b
    li t3,2
    bne t2,t3,failed
    li t0,0x100000
    li t1,0x5555
    sw t1,0(t0)
3:  j 3b
failed:
    li t0,0x100000
    li t1,0x13333
    sw t1,0(t0)
4:  j 4b
"""
    if translated:
        source = "    j probe_translated\n" + rvv_sbt.translate_program(_program(source))
    _execute(tmp_path, ".text\n.globl _start\n_start:\n" + source)
