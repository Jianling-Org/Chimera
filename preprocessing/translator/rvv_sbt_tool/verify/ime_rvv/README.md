# IME execution and full-state verification

This runner generates symbolic assembly, lowers it through the public entry,
and executes the emitted RVV against an independent C reference. It covers the
46 forms, Int8 m1/mf4, mixed dependencies and the documented software layout
overlap extension. Native A100 comparisons use separate native-legal suites.

## QEMU reference checks

```sh
python3 verify/ime_rvv/run_verify.py \
  --cc /path/to/riscv64-elf-gcc \
  --qemu /path/to/qemu-system-riscv64 \
  --float-format fp16 \
  --build-dir /tmp/ime-rvv-check
```

QEMU uses `virt`, one hart, VLEN=1024, ELEN=64 and standard half support, without
vendor IME. The runner's controlled test format defaults to fp16; repeat with
`--float-format bf16` for the software candidate. This option neither configures
native MCPM nor establishes native BF16 equivalence.

The runner writes `case-counts.json` for the generated revision. Check completed
and rejected counts against that run's generated cases; generating a case set
does not establish native execution.

The suite checks:

- All 32x128 B vector registers, all GPRs/FPRs, sp and vl/vtype/vstart/vcsr/fcsr.
- Non-output bytes, including each mf4 destination's high 96 B.
- Source/temporary collisions, every even integer destination, v31, input aliases and accumulator wraparound.
- e8/e16/e32/e64, four tail/mask policies and zero/one/full vl; canonical mf4 cases also scan every vl.
- Layout immediates, signed saturation boundaries and all eight initial vcsr values.
- Sparse valid/invalid masks, compressed reconstruction and source/mask aliases.
- HP/FP NaN, Inf, DAZ, zero signs, rounding and exact sticky fflags while preserving frm.
- Per-instruction CSR boundaries in mixed m1/mf4/SP/HP/FP/layout sequences, not just the final restored state.
- Nonzero-vstart, unsupported LMUL/vill and invalid family/mode rejections, resumed only from the intended trap.

C references remain separate from production lowering: integer/nibble loops,
sparse reconstruction by bit order, five-limb HP exact accumulation, and FP
normalized 47-bit alignment. Literal fixtures and independent Python/C checks
pin their boundary behavior; host floating-point approximations are not the
numerical oracle.

Canaries bound the deepest expansion frame, and static control-flow checks run
before compilation. The Int8 dispatch header is released before entering either
m1 or mf4 body, so depths do not add. Sparse/HP use 1744/1376 B; FP uses
2720/2848 B. Large canary offsets use computed addresses. Borrowed HP ft0..ft2
are included in complete FPR checks.

## A100 execution modes

Arrange A100 affinity using the board's launch procedure; the program reports
its CPU and requires vlenb=128.

```sh
# Translated RVV against the independent C reference; no native IME linked.
python3 verify/ime_rvv/run_verify.py --linux --cc gcc \
  --float-format fp16 --build-dir /tmp/ime-rvv-oracle

# Native and translated integer forms against the same reference.
python3 verify/ime_rvv/run_verify.py --native --cc gcc \
  --integer-only --build-dir /tmp/ime-rvv-native-integer
```

`--native` requires a vendor compiler supporting xsmtvdotii and actual A100 IME.
The broader suite contains software destination/source overlaps that trap
natively, so it is not the recommended full native comparison. Source-format
declarations must match the machine; available evidence does not establish a
safe native BF16 selection interface.

For native legality and direct production-sequence comparisons use the
[validation tools](../ime_legality/README.md). Keep native-format comparisons
separate from target-RVV checks of the BF16 software candidate.

## Artifacts and interpretation

The build directory retains `input.s`, `translated.s`, `native.s`, `cases.h`,
`case-counts.json`, the ELF and runner output. Native mode links original IME;
Linux oracle mode does not. QEMU checks the software contract; direct A100
comparison checks the measured hardware behavior. None is a throughput claim.

[IME_RVV.md](../../docs/IME_RVV.md) defines the current input and state contract.
Historical board-level raw results are archived separately and are not part of
the source distribution. A checkout alone does not establish completed
target-hardware validation. Use a new build directory for each run and retain
its inputs, outputs, source hashes and tool versions.
