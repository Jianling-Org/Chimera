# SPDX-License-Identifier: Apache-2.0
"""Compare forward warm MAC execution and cold reentry with native RVV1024."""

import subprocess

import pytest

import rvv_sbt_rvv as translator
from riscv.frontend.model import RVFunction
from riscv.frontend.parser import AsmParser
from riscv.extensions.rvv.runtime.contract import RVV1024_TO_RVV256
from test_rvv256_vstart import _LINK, _START, riscv_tools


_SOURCE = """
vand.vi v5, v4, 15
vsrl.vx v4, v5, a1
vsetvli zero, zero, e16, m1, tu, mu
vzext.vf2 v8, v3
li a2, 2
.Lagain:
vmacc.vx v5, a1, v5
vmacc.vx v28, a1, v5
vmacc.vx v29, a1, v8
addi a2, a2, -1
bnez a2, .Lagain
vadd.vi v8, v8, 1, v0.t
vadd.vv v10, v8, v28
vmv1r.v v9, v3
vsetvli zero, zero, e8, mf2, tu, mu
vor.vv v4, v3, v5
ret
"""


def _run(tmp_path, tools, assembly, vlen, name):
    compiler, qemu = tools
    (tmp_path / f"{name}.S").write_text(assembly)
    built = subprocess.run([
        compiler, "-march=rv64gcv", "-mabi=lp64d", "-mcmodel=medany",
        "-msmall-data-limit=0", "-fno-tree-vectorize", "-fno-builtin",
        "-ffreestanding", "-nostdlib", "-O2", "-T", "link.ld",
        "start.S", "main.c", f"{name}.S", "-o", f"{name}.elf",
    ], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert built.returncode == 0, built.stderr
    result = subprocess.run([
        qemu, "-M", "virt", "-cpu", f"rv64,v=true,vlen={vlen},elen=64",
        "-m", "128M", "-nographic", "-bios", "none", "-kernel",
        str(tmp_path / f"{name}.elf"),
    ], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert len(result.stdout.splitlines()) == 6, result.stdout
    return result.stdout


@pytest.mark.parametrize("scalar", ["a1", "t0", "t1", "t6", "sp"])
@pytest.mark.parametrize("reenter", [False, True])
def test_forward_sequence_and_cold_reentry_match_native(tmp_path, riscv_tools, reenter, scalar):
    source = _SOURCE.replace(", a1", f", {scalar}")
    instructions = AsmParser().parse_string(source)
    function = RVFunction("cached", 0, instructions)
    translated = translator.translate_function(
        function, init_vtype="sew=8,lmul=0.5,tu,mu", tls_state=False,
    )
    assert ".Lcached_warm_" in translated
    # Enter after the first data instruction, with arbitrary hardware vectors/CSRs.
    start = 1 if reenter else 0
    target = f".Lcached_cold_{instructions[start].address:x}" if reenter else "cached"
    stack_setup = ""
    stack_finish = ""
    call_target = f"    j {target}"
    data = ""
    if scalar == "sp":
        data = "\n.bss\n.balign 16\nprobe_frame:\n.space 16\n"
        stack_setup = "    la t0, probe_frame\n    sd sp, 0(t0)\n    sd ra, 8(t0)\n    li sp, 0x800f0040\n"
        stack_finish = "    la t0, probe_frame\n    ld ra, 8(t0)\n    ld sp, 0(t0)\n"
        call_target = f"    call {target}\n" + stack_finish + "    ret"
    scalar_setup = "" if scalar == "sp" else f"    li {scalar}, 3"
    translated += f"""
.globl probe
probe:
    li t0, 256
    vsetvli zero, t0, e8, m8, ta, ma
    vmv.v.i v0, -1
    vmv.v.i v8, -1
    vmv.v.i v16, -1
    vmv.v.i v24, -1
    csrwi vcsr, 7
    csrwi vstart, 7
{stack_setup}{scalar_setup}
{call_target}
"""
    native = [".text", ".globl probe", "probe:", "    la t0, storage"]
    for index in range(32):
        native.extend((f"    vl1re8.v v{index}, (t0)", "    addi t0, t0, 128"))
    native.extend(("    vsetvli zero, a0, e8, mf2, tu, mu", "    csrwi vcsr, 0"))
    native.extend((stack_setup, scalar_setup))
    native.extend(source.strip().splitlines()[start:-1])
    native.append(stack_finish)
    native.append("    la t0, storage")
    for index in range(32):
        native.extend((f"    vs1r.v v{index}, (t0)", "    addi t0, t0, 128"))
    native.extend(("    li t1, 0x1000", "    la t0, storage", "    add t0, t0, t1"))
    for csr, offset in [("vstart", 0), ("vcsr", 24), ("vl", 32), ("vtype", 40)]:
        native.extend((f"    csrr t1, {csr}", f"    sd t1, {offset}(t0)"))
    native.extend(("    ret", data))
    translated += data
    (tmp_path / "link.ld").write_text(_LINK)
    (tmp_path / "start.S").write_text(_START)
    (tmp_path / "main.c").write_text(r'''
#include <stdint.h>
uint8_t storage[0x1040] __attribute__((aligned(128)));
__asm__(".globl @STATE@\n"
        ".set @STATE@, storage\n");
extern void probe(unsigned long, unsigned long);
static void put(char c) { *(volatile char *)0x10000000 = c; }
static void dump(const uint8_t *p, unsigned n) {
    for (unsigned i = 0; i < n; ++i) {
        put("0123456789abcdef"[p[i] >> 4]);
        put("0123456789abcdef"[p[i] & 15]);
    }
}
int main(void) {
    unsigned lengths[] = {0, 1, 7, 16, 63, 64};
    for (unsigned k = 0; k < 6; ++k) {
        for (unsigned i = 0; i < sizeof(storage); ++i) storage[i] = (i * 37 + 13) & 255;
        for (unsigned i = 0x1000; i < sizeof(storage); ++i) storage[i] = 0;
        *(uint64_t *)(storage + 0x1020) = lengths[k];
        *(uint64_t *)(storage + 0x1028) = 7;
        *(uint64_t *)(storage + 0x1030) = 128;
        probe(lengths[k], 3);
        dump(storage, 4096);
        dump(storage + 0x1000, 64);
        put('\n');
    }
}
'''.replace('@STATE@', RVV1024_TO_RVV256.state_symbol))
    expected = _run(tmp_path, riscv_tools, "\n".join(native), 1024, "native")
    actual = _run(tmp_path, riscv_tools, translated, 256, "cached")
    assert actual == expected
