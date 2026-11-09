# A100 IME to native RVV

`ime_sbt_rvv.py` expands A100 IME instructions into standard RVV at VLEN=1024.
Source and target share the physical vector-register layout. Ordinary scalar
and RVV instructions retain their native assembly.

```sh
python3 ime_sbt_rvv.py kernel.s -o kernel_rvv.s
```

The API is `ime_sbt_rvv.translate_assembly(source)`. HP/FP instructions require
a source-format declaration:

```sh
python3 ime_sbt_rvv.py kernel.s --float-format fp16 -o kernel_rvv.s
```

Use `translate_assembly(source, float_format="fp16")` or `"bf16"` in Python.
The declaration is fixed for one translation; it does not configure hardware
or track runtime format changes. No format-control interface was identified:
the toolchain encodes the `mcpm` alias as CSR `0x7c1`, and that read instruction
traps in user mode, but this does not establish the A100 BF16 register or bit.
Omitting the format for HP/FP is rejected. Integer, sparse and layout callers
need no declaration.

**BF16 remains a software candidate:** independent references and target-RVV
checks do not establish native BF16 equivalence. Native comparison must use a
known source format. See the [validation tools](../verify/ime_legality/README.md).
The primary specification is [SpacemiT IME profile v0.6](https://github.com/spacemit-com/docs-ai/blob/main/en/architecture/ime_extension.md);
measured compatibility behavior and corrections are recorded separately.

## Input and supported forms

The registry contains 46 forms and 34 mnemonics. Input is pre-expanded symbolic
assembly, one instruction per line. Labels, symbolic relocations and supported
assembler directives are retained. Raw instruction encodings, objdump, macros,
includes, assembler conditionals and legacy unprefixed IME names are rejected.
This entry does not generate a Runtime offset map or consume arbitrary ELF.

| Family | Forms | Canonical operands | Mode |
|---|---:|---|---|
| `smt.vmadot{,u,us,su}` | 8 | `vd, vs1, vs2, i4\|i8` | Int4 m1; Int8 m1/mf4 |
| `smt.vmadot1/2/3{,u,us,su}` | 12 | `vd, vs1, vs2, i8` | m1/mf4 |
| `smt.vpack.vv`, `smt.vupack.vv`, four narrow forms | 6 | `vd, vs1, vs2, imm2` | m1 |
| `smt.vmadot{,u,us,su}.sp` | 8 | `vd, vs1, vs2, v0\|v1, imm2, i4\|i8` | m1 |
| `smt.vmadot{,u,us,su}.hp` | 8 | `vd, vs1, vs2, v0\|v1, imm3, i4\|i8` | m1; explicit format |
| `smt.vfwmadot{,1,2,3}` | 4 | `vd, vs1, vs2` | m1; explicit format |

Integer and FP32 destinations use an even vd/vd+1 pair, disjoint from their
complete source groups. Sliding A starts at an even register and includes
vs1+1. HP has one destination, v0..v31, disjoint from both inputs and scale.
SP has an even A pair and an even destination pair; the destination must also
avoid its mask. Source operands may alias each other.

Pack/unpack require even vd and produce two registers. Narrowing produces one
register at any v0..v31. Their destination/source overlaps use snapshots as a
software extension; tested native A100 conflicting layouts trap, so native
comparisons exclude those tuples. The extension does not reproduce their trap.

Execution requires vlenb=128, a legal vtype, zero vstart and a usable ABI-aligned
stack. Unsupported runtime configurations restore borrowed GPRs/sp before an
illegal instruction. Int8 mode is selected from the current vtype. Base opcodes
share an opcode-level LMUL metadata union for i4/i8, but the i4 runtime guard
remains m1-only. The v0.6 guaranteed profile is m1; Int8 mf4 follows measured
A100 compatibility behavior.

## Instruction-boundary state

Every source instruction independently owns its guards, snapshots, computation,
writeback and restoration. There is no cross-instruction fusion, transformed
operand reuse or delayed commit. Functions and matrix shapes do not select an
operator replacement. Only the declared output registers and HP/FP exception
flags may change.

Whole-register snapshots precede temporary use. Temporary vectors are restored
before destination commit, including outputs in the borrowed-register range.
All non-output vector bytes, GPRs/FPRs and sp survive; vl/vtype/vstart/vcsr are
preserved. Integer/layout operations preserve fcsr. HP/FP preserve frm and OR
their newly raised exceptions into the old fflags.

| Calculation | Private frame bytes |
|---|---:|
| Int8 m1, direct destination | 1104 base / 1232 sliding |
| Int8 m1, temporary accumulator | 1360 base / 1488 sliding |
| Int8 mf4 | 976 base / 1104 sliding |
| Int4 | 976 |
| Pack / unpack / narrow | 592 / 976 / 848 |
| Sparse | 1744 |
| HP | 1376 |
| Floating dot | 2720 base / 2848 sliding |

Int8's 16-byte mode-dispatch header restores t0/t1 and sp before entering either
body, so frame depths do not add. The m1 calculation body is unchanged; its
normal path has eleven additional dispatch instructions. Large frames use
aligned split sp adjustments and computed addresses. New-family performance
and mf4 dispatch overhead have not been remeasured.

There is no persistent simulated vector state. Ordinary OS interrupt save and
restore can resume target execution, but source-instruction recovery, unwind or
Runtime migration from the middle of an expansion is not implemented. The
supported observation point is the completed source instruction.

## Arithmetic and layouts

Integer suffixes select signed/signed, unsigned/unsigned, unsigned/signed and
signed/unsigned A/B, respectively. Accumulation is modulo 2^32; Int4 element 2n
is the low nibble of byte n. The fixed tile is computed independently of vl.
Incoming SEW is not the fixed i4/i8 operand width.

| Path | Geometry and physical payload |
|---|---|
| Int8 m1 | M=N=8, K=16; A/B 128 B each, C 256 B |
| Int4 m1 | M=N=8, K=32; A/B 128 B each, C 256 B |
| Int8 mf4 | M=N=4, K=8; A/B low 32 B, C each destination's low 32 B |

m1 sliding A starts at byte offsets 16/32/48. mf4 A concatenates the low 32 B of
A and A+1 and starts at offsets 8/16/24; each destination's high 96 B is retained.
The mf4 body compacts only its private A snapshot and computes four VL=4 rows.

The current m1 Int8 implementation transposes A/B into K-major work slots and
uses VL=32 MACs with two-shift byte extraction. Non-conflicting outputs can
accumulate directly. For direct base outputs, A=v2/v3 and B outside v0..v3 avoid
redundant source copies; all other cases retain snapshots. These choices use
only the current instruction's operands and retain complete state protection.
Pack uses aligned scalar copies and borrows only t0/t1, without changing vl/vtype.

### Layout transforms

| Instructions | Incoming SEW | Transform | Result bytes |
|---|---|---|---:|
| pack/upack | 8/16/32/64 | Interleave/de-interleave unchanged elements | 256 |
| vnpack/vnspack | 8/16/32 | Source 2xSEW to SEW | 128 |
| vnpack4/vnspack4 | 8/16/32/64 | Fixed 8-to-4 | 128 |

Pack/upack imm0 selects a SEW-bit chunk; imm1/2/3 select 128/256/512 bits.
Unpack extracts even/odd chunks from the logical concatenation of both sources.
Narrow imm0/1/2/3 selects 64/128/256/512 **input** bits per source chunk; the
narrowed A chunk precedes B's, each half as large. e32/imm0 is supported.
Ordinary narrow e64 traps natively and remains rejected. Saturating forms use
signed clamp then truncation, preserving vxrm/vxsat. e8/imm3's 32-lane ordinary
narrow configuration uses register AVL rather than the 5-bit vsetivli immediate.

### Sparse

SP Int8 uses dense A=8x32 (256 B), compressed B=8x16 (128 B) and 64 Int32 outputs.
Int4 uses dense A=8x64 nibbles and compressed B=8x32 nibbles with the same bytes.
Each 2:4 nibble chooses two A positions in ascending order for two compressed B
values; other masks contribute zero. Int8 mask segments are 32 B, imm0..3;
Int4 segments are 64 B, imm0..1. Reserved Int4 segments 2/3 are rejected.

### HP and floating dot

HP combines integer dot, scale and old C before one 16-bit RNE. imm0..7 selects
eight scale values, one per output column. Source scale/C subnormals become
signed zero; output subnormals are retained. F64 RTZ, odd jamming, ROD FP32 and
integer destination rounding preserve tiny-addend direction without double
rounding; ft0..ft2 are saved and restored.

Floating dot normalizes its eight products and FP32 C, aligns each magnitude
to the per-output maximum exponent with leading bit 46, truncates toward zero,
sums and rounds once to FP32. Alignment loss does not raise NX. This measured
behavior cannot be replaced with sequential FP32 FMA. The target uses exact
F64 products and power-of-two scaling through RTZ Int64 conversion, then an
exact integer sum and final FP32 RNE.

FP16/BF16 inputs and FP32 C subnormals become signed zero. NaNs are canonical;
sNaN, zero-times-Inf and opposing Inf raise NV even with qNaN present. A zero result is
negative only if every term is negative zero; finite cancellation gives +0.
HP/FP use fixed RNE independent of incoming frm, preserving its field. Target
FP16 widening requires standard Zvfh; BF16 uses integer placement
and FP32-to-F64 conversion. Native BF16 arithmetic remains unconfirmed.

## Architecture and validation

`translation.py` retains source text and uses strict preflight,
`TranslationPipeline.prepare` and fresh `EmissionSession`. `backend.py` supplies
the profile, native context and registry aggregation. Family lowerers follow
`InstructionSpec -> LoweringPlan -> LoweringResult`; `block.py` owns physical
frames and guards, with no Runtime migration-state ABI.

| Module | Responsibility |
|---|---|
| `integer.py` | Int4/Int8 m1 and Int8 mf4 lowering; Int4 products shared with HP |
| `rearrange.py`, `sparse.py` | Layout and structured-sparse families |
| `scaled.py`, `floating_dot.py` | HP reconstruction and aligned floating dot |
| `float_support.py` | Source-format decoding and integer destination rounding |

- [Validation tools](../verify/ime_legality/README.md): native legality and differential checks.
- [QEMU/full-state runner](../verify/ime_rvv/README.md): independent C references and boundary checks.

Historical board-level raw results are archived separately and are not part of
the source distribution. A checkout alone does not establish completed
target-hardware validation; reruns must record their own source, tools and modes.
