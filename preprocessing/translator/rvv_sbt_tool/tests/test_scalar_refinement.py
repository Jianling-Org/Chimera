# SPDX-License-Identifier: Apache-2.0
"""State boundaries for scalar CSR-store elision and pointer reuse."""

import subprocess

import pytest

from test_review_arithmetic_execution import _compare, _translated
from test_scalar_q3_gemm import _START, _LINK
from test_rvv256_vstart import riscv_tools


@pytest.mark.parametrize("command", [
    "vmseq.vi v0,v16,0", "vzext.vf2 v8,v16",
    "vmacc.vx v8,a0,v16", "vwmacc.vv v8,v16,v24",
])
@pytest.mark.parametrize("vl", [0, 8])
def test_optimized_arithmetic_resumes_at_nonzero_vstart(tmp_path, riscv_tools, command, vl):
    _compare(tmp_path, riscv_tools, f"csrwi vstart,1\n{command}", backend="scalar",
             lmul=4, setup="li a0,5", lengths=[vl])


def test_guest_store_to_state_still_clears_vstart(tmp_path, riscv_tools):
    compiler, qemu = riscv_tools
    (tmp_path / "start.S").write_text(_START)
    (tmp_path / "link.ld").write_text(_LINK)
    body = _translated("vse64.v v8,(a0)", 64, 1, "scalar")
    (tmp_path / "probe.S").write_text(f".text\n.globl probe\nprobe:\n{body}\nret\n")
    (tmp_path / "main.c").write_text(r'''
#include <stdint.h>
uint8_t fixture[0x1040 + 128] __attribute__((aligned(64)));
uint8_t before[sizeof(fixture)];
__asm__(".globl simulated_cpu_state\n.set simulated_cpu_state, fixture + 64\n");
extern void probe(void *);
int main(void) {
    for (unsigned i=0; i<sizeof(fixture); ++i) fixture[i]=(i*37+13)&255;
    uint8_t *state=fixture+64;
    *(uint64_t *)(state+0x1000)=0;
    *(uint64_t *)(state+0x1020)=1;
    *(uint64_t *)(state+0x1028)=24;
    *(uint64_t *)(state+0x1030)=128;
    if (!*(uint64_t *)(state+8*128)) return 1;
    for (unsigned i=0; i<sizeof(fixture); ++i) before[i]=fixture[i];
    probe(state+0x1000);
    for (unsigned i=0; i<sizeof(fixture); ++i)
        if (fixture[i]!=before[i]) return 1;
    return 0;
}
''')
    build = subprocess.run([
        compiler, "-march=rv64gc", "-mabi=lp64d", "-mcmodel=medany",
        "-msmall-data-limit=0", "-fno-tree-vectorize", "-fno-builtin",
        "-ffreestanding", "-nostdlib", "-O2", "-T", "link.ld",
        "start.S", "main.c", "probe.S", "-o", "probe.elf",
    ], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert build.returncode == 0, build.stderr
    run = subprocess.run([
        qemu, "-M", "virt", "-cpu", "rv64,v=false", "-m", "128M",
        "-nographic", "-bios", "none", "-kernel", str(tmp_path / "probe.elf"),
    ], capture_output=True, text=True, timeout=20)
    assert run.returncode == 0, (run.stdout, run.stderr)
