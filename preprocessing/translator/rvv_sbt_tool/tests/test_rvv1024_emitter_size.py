# SPDX-License-Identifier: Apache-2.0
"""Native scalar sizing must not weaken the dual-entry JAL range guard."""

import pytest

import rvv_sbt_rvv1024 as translator
from riscv.frontend.model import RVFunction
from riscv.frontend.parser import AsmParser
from riscv.extensions.rvv.translation import dual_entry as emitter


@pytest.mark.parametrize("line", (
    "    add t0, t1, t2",
    "    addi sp, sp, -16",
    "    sub t0, t6, tp",
    "    xor t0, t0, t1",
    "    xori t0, t0, 7",
    "    and t0, t0, t1",
    "    andi t0, t0, 255",
    "    ld t0, 32(t1)",
    "    sd t6, 0(sp) # source t6 protection",
    "    fld fa0, 0x10(a0)",
    "    lui t0, 0x10000",
    "    auipc t0, 0",
))
def test_explicit_native_scalar_forms_have_a_four_byte_upper_bound(line):
    assert emitter._instruction_size_upper_bound(line) == 4


@pytest.mark.parametrize("line", (
    "    li t0, 0x123456789abcdef0",
    "    li t0, 1",
    "    ld t0, global_symbol",
    "    sd t0, global_symbol, t1",
    "    la.tls.ie t6, state",
    "    mv t0, t1",
    "    beq t0, t1, .Lfar",
    "    j .Lfar",
    "    vsetvli zero, t0, e16, mf4, tu, mu",
    "    unknown_pseudo t0, t1",
))
def test_pseudo_unknown_and_branch_forms_keep_the_original_conservative_bound(line):
    assert emitter._instruction_size_upper_bound(line) == 32


@pytest.mark.parametrize("line", ("", "    # comment", ".Lentry:", "    .globl function"))
def test_non_instruction_lines_do_not_contribute(line):
    assert emitter._instruction_size_upper_bound(line) == 0


@pytest.mark.parametrize("offset", ("-2048", "2047", "-0x800", "0x7ff", "0"))
@pytest.mark.parametrize("opcode,register", (("ld", "t0"), ("sd", "t6"), ("fld", "fa0")))
def test_memory_native_bound_includes_exact_signed_twelve_bit_limits(offset, opcode, register):
    assert emitter._instruction_size_upper_bound(f"{opcode} {register}, {offset}(sp)") == 4


@pytest.mark.parametrize("offset", ("-2049", "2048", "-0x801", "0x800", "0x123456789abcdef0"))
def test_large_memory_offsets_keep_the_conservative_bound(offset):
    assert emitter._instruction_size_upper_bound(f"ld t0, {offset}(t1)") == 32


@pytest.mark.parametrize("line", (
    "add t0, t1, t2; li t3, 0x123456789abcdef0",
    "ld t0, 0(t1); sd t0, 8(t1)",
    ".Lentry:; addi sp, sp, -16",
    ".option push; nop",
))
def test_multiple_statements_never_inherit_the_first_native_opcode_bound(line):
    assert emitter._instruction_size_upper_bound(line) == 32


def test_a_semicolon_inside_a_comment_is_not_an_additional_statement():
    assert emitter._instruction_size_upper_bound("ld t0, 0(t1) # scalar load; one instruction") == 4


@pytest.mark.parametrize("bound,dual", (((1 << 20) - 65, True),
                                       ((1 << 20) - 64, False),
                                       ((1 << 20) + 1, False)))
def test_dual_emitter_keeps_the_original_one_mib_fallback_boundary(monkeypatch, bound, dual):
    assigned = False
    original = emitter._instruction_size_upper_bound

    def injected_upper_bound(line):
        nonlocal assigned
        if not assigned and original(line):
            assigned = True
            return bound
        return 0

    monkeypatch.setattr(emitter, "_instruction_size_upper_bound", injected_upper_bound)
    instructions = AsmParser().parse_string("vmacc.vx v3, a1, v5\nvmacc.vx v3, a2, v5\nret")
    function = RVFunction("range_test", instructions[0].address, instructions=instructions)
    assembly = translator.translate_function(function, init_vtype="sew=16,lmul=1,tu,mu", strict=True)
    assert assigned
    assert (".Lrange_test_warm_" in assembly) is dual
    assert (".Lrange_test_cold_" in assembly) is dual
