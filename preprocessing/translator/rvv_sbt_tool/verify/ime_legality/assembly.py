#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate a signal-safe native test wrapper, preserving the caller ABI."""

from pathlib import Path
import sys


def generate():
    lines = [
        ".option norelax",
        ".text",
        ".align 2",
        ".globl run_probe",
        ".type run_probe,@function",
        "run_probe:",
        "    addi sp,sp,-1536",
    ]
    for reg in range(1, 32):
        if reg != 2:
            lines.append(f"    sd x{reg},{reg*8}(sp)")
    lines += [f"    fsd f{reg},{256+reg*8}(sp)" for reg in range(32)]
    for i, csr in enumerate(("vl", "vtype", "vstart", "vcsr", "fcsr")):
        lines += [f"    csrr t0,{csr}", f"    sd t0,{512+i*8}(sp)"]
    lines += ["    csrw vstart,zero", "    vsetivli zero,1,e8,m1,tu,mu", "    la t0,input_vectors"]
    for reg in range(32):
        lines += [f"    vl1re8.v v{reg},(t0)", "    addi t0,t0,128"]
    lines += ["    la t0,input_vectors"]
    lines += [f"    fld f{reg},{reg*8}(t0)" for reg in range(32)]
    lines += [
        "    la t0,configuration",
        "    ld t1,24(t0)",
        "    csrw vcsr,t1",
        "    ld t1,32(t0)",
        "    csrw fcsr,t1",
        "    ld t1,0(t0)",
        "    ld t2,8(t0)",
        "    vsetvl zero,t2,t1",
        "    ld t1,16(t0)",
        "    csrw vstart,t1",
        "    la t0,current_record",
        "    ld t0,0(t0)",
    ]
    for i, csr in enumerate(("vl", "vtype", "vstart", "vcsr", "fcsr", "vlenb")):
        lines += [f"    csrr t1,{csr}", f"    sd t1,{1024+i*8}(t0)"]
    lines += [f"    fsd f{reg},{512+reg*8}(t0)" for reg in range(32)]
    lines += ["    li t2,5216", "    add t2,t0,t2", "    li t1,1", "    sw t1,0(t2)"]
    # Keep gp/tp valid for the C signal handler; ra/t0 are the exact return
    # and stub addresses. All other GPRs carry distinct sentinels.
    for reg in range(6, 32):
        lines.append(f"    li x{reg},{0x13570000+1021*reg}")
    lines += ["    la ra,.L_after_probe", "    la t0,probe_code", "    ld t0,0(t0)"]
    lines += [f"    sd x{reg},{576+reg*8}(sp)" for reg in range(32)]
    lines += ["    jr t0", ".L_after_probe:"]
    lines += [f"    sd x{reg},{832+reg*8}(sp)" for reg in range(32)]
    lines += [
        "    la t0,current_record",
        "    ld t0,0(t0)",
        "    li t2,5216",
        "    add t2,t0,t2",
        "    li t1,2",
        "    sw t1,0(t2)",
    ]
    for i, csr in enumerate(("vl", "vtype", "vstart", "vcsr", "fcsr", "vlenb")):
        lines += [f"    csrr t1,{csr}", f"    sd t1,{1072+i*8}(t0)"]
    lines += [f"    fsd f{reg},{768+reg*8}(t0)" for reg in range(32)]
    for target, source in ((0, 576), (256, 832)):
        for reg in range(32):
            lines += [f"    ld t1,{source+reg*8}(sp)", f"    sd t1,{target+reg*8}(t0)"]
    lines += ["    csrw vstart,zero", "    vsetivli zero,1,e8,m1,tu,mu", "    addi t0,t0,1120"]
    for reg in range(32):
        lines += [f"    vs1r.v v{reg},(t0)", "    addi t0,t0,128"]
    lines += [
        "    la t0,current_record",
        "    ld t0,0(t0)",
        "    li t2,5228",
        "    add t2,t0,t2",
        "    li t1,1",
        "    sw t1,0(t2)",
        "    ld t0,512(sp)",
        "    ld t1,520(sp)",
        "    vsetvl zero,t0,t1",
        "    ld t0,536(sp)",
        "    csrw vcsr,t0",
    ]
    lines += [f"    fld f{reg},{256+reg*8}(sp)" for reg in range(32)]
    lines += ["    ld t0,544(sp)", "    csrw fcsr,t0", "    ld t0,528(sp)", "    csrw vstart,t0"]
    for reg in range(1, 32):
        if reg != 2:
            lines.append(f"    ld x{reg},{reg*8}(sp)")
    lines += [
        "    addi sp,sp,1536",
        "    ret",
        ".size run_probe,.-run_probe",
        '.section .note.GNU-stack,"",@progbits',
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(generate())
