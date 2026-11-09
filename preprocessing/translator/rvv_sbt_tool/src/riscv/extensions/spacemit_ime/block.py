"""Local native-register frame; no persistent simulated vector state."""

from dataclasses import dataclass

GPRS = tuple(f"t{i}" for i in range(7))
VL_OFFSET = 56
VTYPE_OFFSET = 64
TEMP_BASE = 80


@dataclass(frozen=True)
class FrameLayout:
    """Reserve A/B working slots after the borrowed-register snapshots.

    All slots are whole 128-byte registers. Temporaries need not be consecutive;
    destination_count is zero when the body accumulates in architectural outputs.
    The scalar header and all register slots preserve 16-byte stack alignment.
    """

    a_registers: tuple[str, ...]
    destination_count: int
    temporary_registers: tuple[str, ...] = ("v0", "v1", "v2")
    saved_gprs: tuple[str, ...] = GPRS
    changes_configuration: bool = True
    workspace_bytes: int = 0

    @property
    def temporary_offsets(self) -> dict[str, int]:
        return {reg: TEMP_BASE + 128 * i for i, reg in enumerate(self.temporary_registers)}

    @property
    def a_offset(self) -> int:
        return TEMP_BASE + 128 * len(self.temporary_registers)

    @property
    def b_offset(self) -> int:
        return self.a_offset + 128 * len(self.a_registers)

    @property
    def c_offset(self) -> int:
        return self.b_offset + 128

    @property
    def workspace_offset(self) -> int:
        return self.c_offset + 128 * self.destination_count

    @property
    def size(self) -> int:
        return self.workspace_offset + self.workspace_bytes


def address(offset: int, register: str = "t0") -> list[str]:
    if -2048 <= offset <= 2047:
        return [f"    addi {register}, sp, {offset}"]
    return [f"    li {register}, {offset}", f"    add {register}, sp, {register}"]


def _adjust_sp(amount: int) -> list[str]:
    # Split large private frames without borrowing a GPR before it is saved.
    lines = []
    while amount:
        step = max(-2048, min(2032, amount))
        lines.append(f"    addi sp, sp, {step}")
        amount -= step
    return lines


def restore_gprs(frame: FrameLayout) -> list[str]:
    return [*(f"    ld {reg}, {i * 8}(sp)" for i, reg in enumerate(frame.saved_gprs)),
            *_adjust_sp(frame.size)]


def begin(frame: FrameLayout, vd: str, vs2: str, fail: str, *,
          snapshot_destination: bool = True, snapshot_sources: bool = True,
          lmul_code: int = 0) -> list[str]:
    lines = _adjust_sp(-frame.size)
    lines += [f"    sd {reg}, {i * 8}(sp)" for i, reg in enumerate(frame.saved_gprs)]
    # Guards precede vector stores and configuration changes. Rejection restores
    # every register we touched, including sp, before raising an illegal opcode.
    lines += [
        "    csrr t0, vlenb", "    li t1, 128", f"    bne t0, t1, {fail}",
        "    csrr t0, vstart", f"    bnez t0, {fail}",
        "    csrr t0, vtype", f"    bltz t0, {fail}",
        "    andi t1, t0, 7",
    ]
    if lmul_code:
        lines.append(f"    xori t1, t1, {lmul_code}")
    lines.append(f"    bnez t1, {fail}")
    if frame.changes_configuration:
        lines += [f"    sd t0, {VTYPE_OFFSET}(sp)",
                  "    csrr t0, vl", f"    sd t0, {VL_OFFSET}(sp)"]
    else:
        # Snapshot addressing uses only t0. Keep the original vtype in t1
        # for a configuration-preserving body's local width dispatch.
        lines.append("    mv t1, t0")
    for reg, offset in frame.temporary_offsets.items():
        lines += [*address(offset), f"    vs1r.v {reg}, (t0)"]
    # Sources are copied before temporary use unless the body consumes their
    # original registers first. Physical-state protection above is unconditional.
    snapshots = []
    if snapshot_sources:
        snapshots = [(reg, frame.a_offset + 128 * i) for i, reg in enumerate(frame.a_registers)]
        snapshots.append((vs2, frame.b_offset))
    if snapshot_destination:
        snapshots += [(f"v{int(vd[1:]) + i}", frame.c_offset + 128 * i)
                      for i in range(frame.destination_count)]
    for reg, offset in snapshots:
        lines += [*address(offset), f"    vs1r.v {reg}, (t0)"]
    return lines


def end(frame: FrameLayout, vd: str, fail: str, done: str, *,
        writeback_destination: bool = True) -> list[str]:
    lines = []
    for reg, offset in frame.temporary_offsets.items():
        lines += [*address(offset), f"    vl1re8.v {reg}, (t0)"]
    # Restore temporaries first; destination writes must win on overlap.
    if writeback_destination:
        for i in range(frame.destination_count):
            reg, offset = f"v{int(vd[1:]) + i}", frame.c_offset + 128 * i
            lines += [*address(offset), f"    vl1re8.v {reg}, (t0)"]
    if frame.changes_configuration:
        lines += [f"    ld t0, {VL_OFFSET}(sp)", f"    ld t1, {VTYPE_OFFSET}(sp)",
                  "    vsetvl zero, t0, t1"]
    lines += [*restore_gprs(frame), f"    j {done}",
              f"{fail}:", *restore_gprs(frame), "    unimp", f"{done}:"]
    return lines
