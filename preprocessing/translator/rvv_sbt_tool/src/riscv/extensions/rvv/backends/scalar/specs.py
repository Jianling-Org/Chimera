"""标量后端能力表及 builder 执行适配。"""

from __future__ import annotations

from functools import partial

from riscv.extensions.rvv.translation.lowering import (
    lower_assembly_builder,
    AssemblyLineBuilder,
)
from riscv.extensions.rvv.translation.contracts import (
    LoweringResult,
    HandlerContext,
    InstructionSpec,
    InstructionValidationError,
    LoweringPlan,
    MaskPolicy,
    TailPolicy,
    VStartPolicy,
)
from collections.abc import Sequence
from riscv.extensions.rvv.analysis.model import LEGAL_LMULS
from riscv.extensions.rvv.backends.scalar.handlers import arithmetic, config, integer, mask, memory, permutation
from riscv.extensions.rvv.translation import vector_csr as csr
from riscv.extensions.rvv.translation.vstart import apply_vstart_policy
from riscv.extensions.rvv.translation.specs import (
    HandlerRegistry,
    make_scalar_result_resolvers,
)
from riscv.extensions.rvv.translation.validation import validate_source_operands


class ScalarLowerer:
    """执行规格绑定的私有 line builder，并保持标量 fail-fast 合同。"""

    def __call__(
        self, context: HandlerContext, plan: LoweringPlan
    ) -> LoweringResult:
        raw_builder = plan.spec.lowering_metadata
        if not callable(raw_builder):
            raise TypeError(f"{plan.spec.opcode} 的标量规格缺少 assembly builder")
        builder = raw_builder
        try:
            # These builders keep memory writes inside validated vector slots.
            # Guest stores can affect the CSR block and must clear vstart.
            implementation = builder.func if isinstance(builder, partial) else builder
            preserves_zero = implementation in (
                arithmetic._build_integer_lines,
                arithmetic._build_mask_immediate_lines,
                arithmetic._build_float_elementwise_lines,
                arithmetic._build_float_conversion_lines,
                arithmetic._build_whole_register_move_lines,
                arithmetic._build_vfmv_s_f_lines,
                arithmetic._build_vslideup_vi_lines,
                arithmetic._build_vfwadd_wv_lines,
                arithmetic._build_fp_to_narrow_or_integer_lines,
                arithmetic._build_vfredosum_vs_lines,
                integer._build_elementwise_lines,
                integer._build_wide_lines,
                integer._build_fixed_point_lines,
                integer._build_reduction_lines,
                mask._build_compare_lines,
                mask._build_mask_logic_lines,
                mask._build_merge_lines,
                mask._build_popcount_lines,
                permutation._build_extract_lines,
                permutation._build_move_lines,
                permutation._build_slide_one_lines,
                permutation._build_slide_down_lines,
                memory._build_whole_register_memory_lines,
                memory._build_vlm_v_lines,
                memory._build_narrow_memory_lines,
                memory._build_indexed_load_lines,
            ) and plan.spec.category != "memory-store"
            postprocessor = partial(apply_vstart_policy, preserves_zero_vstart=preserves_zero)
            return lower_assembly_builder(context, plan, builder, postprocessor=postprocessor)
        except InstructionValidationError:
            raise
        except ValueError as exc:
            # 寄存器组、SEW/LMUL 和立即数门禁属于具体 form 验证失败；统一
            # 附上当前指令，避免 CLI 只看到没有地址上下文的 ValueError。
            raise InstructionValidationError(context.instruction, str(exc)) from exc


SCALAR_LOWERER = ScalarLowerer()


_ALL_SEWS = frozenset({8, 16, 32, 64})


_FLOAT_SEWS = frozenset({16, 32, 64})
_WIDE_FLOAT_SEWS = frozenset({16, 32})


_ALL_LMULS = frozenset(LEGAL_LMULS)


def _validator(min_operands: int):
    """建立只负责结构归一化的 validator。

    更细的寄存器组、SEW 和立即数限制仍由指令族 builder 以
    ``InstructionValidationError`` 报告；不再用 ``# ERROR`` 文本回传。
    """

    def validate(context: HandlerContext) -> tuple[str, ...]:
        operands = tuple(str(operand).strip() for operand in context.instruction.operands)
        mask = operands[-1].lower() if operands and operands[-1].lower().endswith(".t") else None
        if mask is not None:
            operands = (*operands[:-1], mask)
        base_count = len(operands) - (1 if mask is not None else 0)
        if base_count != min_operands:
            raise InstructionValidationError(
                context.instruction,
                f"{context.instruction.opcode} 需要恰好 {min_operands} 个非掩码操作数，"
                f"实际为 {base_count}",
            )

        spec = context.spec
        if mask is not None:
            if mask != "v0.t":
                raise InstructionValidationError(
                    context.instruction,
                    f"当前仅支持显式 v0.t masked form，实际为 {mask}",
                )
            if spec is None or spec.mask_policy is MaskPolicy.FORBIDDEN:
                raise InstructionValidationError(
                    context.instruction,
                    f"{context.instruction.opcode} 的 masked form 当前未支持",
                )
        if context.instruction.opcode.startswith("vmerge.") and operands[3] != "v0":
            raise InstructionValidationError(context.instruction, "vmerge requires the v0 selector")
        validate_source_operands(context, operands)
        return operands

    return validate


_semantic_outputs, _semantic_inputs = make_scalar_result_resolvers(
    gpr_result_opcodes=frozenset({
        "vsetvli", "vsetivli", "vsetvl",
        "vmv.x.s", "vcpop.m",
        "csrr", "csrrw", "csrrwi", "csrrs", "csrrsi", "csrrc", "csrrci",
    }),
    fpr_result_opcodes=frozenset({"vfmv.f.s"}),
)


def _register(
    registry: HandlerRegistry,
    *,
    opcode: str,
    category: str,
    form: str,
    operand_order: tuple[str, ...],
    min_operands: int,
    builder: AssemblyLineBuilder,
    mask_policy: MaskPolicy,
    sews: frozenset[int] = _ALL_SEWS,
    lmuls: frozenset[float] = _ALL_LMULS,
    reads_old_vd: bool = False,
    vtype_independent: bool = False,
    signedness: str,
    rounding_policy: str,
    state_reads: Sequence[str] = ("vl", "vtype", "vreg"),
    state_writes: Sequence[str] = ("vreg",),
) -> None:
    if category in {"config", "csr"}:
        vstart_policy = VStartPolicy.NOT_APPLICABLE
    elif opcode in {"vcompress.vm", "vcpop.m"} or ("red" in opcode and opcode.endswith(".vs")):
        vstart_policy = VStartPolicy.REQUIRE_ZERO
    else:
        vstart_policy = VStartPolicy.ARCHITECTURAL
    registry.register(InstructionSpec(
        opcode=opcode,
        category=category,
        operand_forms=(form,),
        supported_sews=sews,
        supported_lmuls=lmuls,
        mask_policy=mask_policy,
        tail_policy=(
            TailPolicy.NOT_APPLICABLE
            if category in {"config", "memory-store", "csr"}
            else TailPolicy.UNDISTURBED
        ),
        vstart_policy=vstart_policy,
        reads_old_vd=reads_old_vd or mask_policy is MaskPolicy.V0_ONLY,
        vtype_independent=vtype_independent,
        validator=_validator(min_operands),
        lowerer=SCALAR_LOWERER,
        semantic_inputs=_semantic_inputs,
        semantic_outputs=_semantic_outputs,
        state_reads=frozenset(state_reads) | (
            frozenset() if category in {"config", "csr"} else {"vstart"}
        ),
        state_writes=frozenset(state_writes) | (
            frozenset() if category in {"config", "csr"} else {"vstart"}
        ),
        scalar_instruction_matcher=(csr.is_vector_csr_instruction if category == "csr" else None),
        # 标量后端不是把源 opcode 一对一映射为目标向量 mnemonic，而是发射
        # 带循环/掩码/状态访问的标量序列；不能在能力文档中误写成源 opcode。
        target_mnemonic="scalar-sequence",
        operand_order=operand_order,
        signedness=signedness,
        rounding_policy=rounding_policy,
        lowering_metadata=builder,
    ))


def build_scalar_registry() -> HandlerRegistry:
    """构造标量后端 registry；重复 opcode 会在构造期立即失败。"""

    registry = HandlerRegistry()

    for opcode, form, order, count, builder in (
        (
            "vsetvli",
            "rd, rs1, eSEW, LMUL, tail, mask",
            ("rd", "rs1", "sew", "lmul", "tail", "mask"),
            6,
            config._build_vsetvli_lines,
        ),
        (
            "vsetivli",
            "rd, uimm5, eSEW, LMUL, tail, mask",
            ("rd", "uimm5", "sew", "lmul", "tail", "mask"),
            6,
            config._build_vsetivli_lines,
        ),
        (
            "vsetvl",
            "rd, rs1, rs2",
            ("rd", "rs1", "rs2"),
            3,
            config._build_vsetvl_lines,
        ),
    ):
        _register(
            registry,
            opcode=opcode,
            category="config",
            form=form,
            operand_order=order,
            min_operands=count,
            builder=builder,
            mask_policy=MaskPolicy.FORBIDDEN,
            sews=frozenset(),
            signedness="not-applicable",
            rounding_policy="not-applicable",
            state_reads=("vl", "vtype", "vlenb"),
            state_writes=("vl", "vtype", "vstart"),
        )

    for opcodes, form, order in (
        (("csrr",), "rd, vector-csr", ("rd", "vector-csr")),
        (("csrw", "csrs", "csrc"), "vector-csr, rs1", ("vector-csr", "rs1")),
        (("csrwi", "csrsi", "csrci"), "vector-csr, zimm", ("vector-csr", "zimm")),
        (("csrrw", "csrrs", "csrrc"), "rd, vector-csr, rs1", ("rd", "vector-csr", "rs1")),
        (("csrrwi", "csrrsi", "csrrci"), "rd, vector-csr, zimm", ("rd", "vector-csr", "zimm")),
    ):
        for opcode in opcodes:
            _register(
                registry, opcode=opcode, category="csr", form=form,
                operand_order=order, min_operands=len(order),
                builder=csr._build_vector_csr_lines, mask_policy=MaskPolicy.FORBIDDEN,
                sews=frozenset(), lmuls=frozenset(), vtype_independent=True,
                signedness="raw-csr-value", rounding_policy="not-applicable",
                state_reads=("vector-csr", "vcsr"),
                state_writes=() if opcode == "csrr" else ("vector-csr",),
            )

    arithmetic_specs = (
        ("vfmacc.vf", "vd, rs1, vs2", ("vd", "fp-rs1", "vs2"), 3, arithmetic._build_vfmacc_vf_lines, _FLOAT_SEWS, True, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfmsac.vf", "vd, rs1, vs2", ("vd", "fp-rs1", "vs2"), 3, arithmetic._build_vfmsac_vf_lines, _FLOAT_SEWS, True, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfnmsac.vf", "vd, rs1, vs2", ("vd", "fp-rs1", "vs2"), 3, arithmetic._build_vfnmsac_vf_lines, _FLOAT_SEWS, True, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfmacc.vv", "vd, vs1, vs2", ("vd", "vs1", "vs2"), 3, arithmetic._build_float_elementwise_lines, _FLOAT_SEWS, True, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfmadd.vv", "vd, vs1, vs2", ("vd", "vs1", "vs2"), 3, arithmetic._build_float_elementwise_lines, _FLOAT_SEWS, True, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfwmacc.vv", "wide vd, narrow vs1, narrow vs2", ("wide-vd", "narrow-vs1", "narrow-vs2"), 3, arithmetic._build_vfwmacc_vv_lines, _WIDE_FLOAT_SEWS, True, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vadd.vv", "vd, vs2, vs1", ("vd", "vs2", "vs1"), 3, arithmetic._build_vadd_vv_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "modular-integer", "exact-integer"),
        ("vadd.vi", "vd, vs2, simm5", ("vd", "vs2", "simm5"), 3, arithmetic._build_integer_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "modular-integer", "exact-integer"),
        ("vrsub.vi", "vd, vs2, simm5", ("vd", "vs2", "simm5"), 3, integer._build_elementwise_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "modular-integer", "exact-integer"),
        ("vadd.vx", "vd, vs2, rs1", ("vd", "vs2", "rs1"), 3, arithmetic._build_vadd_vx_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "modular-integer", "exact-integer"),
        ("vfmv.v.f", "vd, fp-rs1", ("vd", "fp-rs1"), 2, arithmetic._build_vfmv_v_f_lines, _FLOAT_SEWS, False, False, MaskPolicy.FORBIDDEN, "floating-point", "not-applicable"),
        ("vfmv.s.f", "vd, fp-rs1", ("vd", "fp-rs1"), 2, arithmetic._build_vfmv_s_f_lines, _FLOAT_SEWS, False, False, MaskPolicy.FORBIDDEN, "floating-point", "not-applicable"),
        ("vfmv.f.s", "fp-rd, vs2", ("fp-rd", "vs2"), 2, arithmetic._build_vfmv_f_s_lines, _FLOAT_SEWS, False, False, MaskPolicy.FORBIDDEN, "floating-point", "not-applicable"),
        ("vmv1r.v", "raw vd, raw vs2", ("raw-vd", "raw-vs2"), 2, arithmetic._build_whole_register_move_lines, frozenset(), False, True, MaskPolicy.FORBIDDEN, "bit-preserving", "not-applicable"),
        ("vmv2r.v", "raw vd, raw vs2", ("raw-vd", "raw-vs2"), 2, arithmetic._build_whole_register_move_lines, frozenset(), False, True, MaskPolicy.FORBIDDEN, "bit-preserving", "not-applicable"),
        ("vmv4r.v", "raw vd, raw vs2", ("raw-vd", "raw-vs2"), 2, arithmetic._build_whole_register_move_lines, frozenset(), False, True, MaskPolicy.FORBIDDEN, "bit-preserving", "not-applicable"),
        ("vmv.v.i", "vd, simm5", ("vd", "simm5"), 2, arithmetic._build_vmv_v_i_lines, _ALL_SEWS, False, False, MaskPolicy.FORBIDDEN, "bit-preserving", "exact-integer"),
        ("vmv.v.x", "vd, rs1", ("vd", "rs1"), 2, arithmetic._build_vmv_v_x_lines, _ALL_SEWS, False, False, MaskPolicy.FORBIDDEN, "bit-preserving", "exact-integer"),
        ("vmv.s.x", "vd, rs1", ("vd", "rs1"), 2, arithmetic._build_vmv_s_x_lines, _ALL_SEWS, True, False, MaskPolicy.FORBIDDEN, "bit-preserving", "exact-integer"),
        ("vfredosum.vs", "vd(m1), vs2(LMUL), vs1(m1)", ("vd-m1", "vs2-lmul", "vs1-m1"), 3, arithmetic._build_vfredosum_vs_lines, _FLOAT_SEWS, True, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfredusum.vs", "vd(m1), vs2(LMUL), vs1(m1)", ("vd-m1", "vs2-lmul", "vs1-m1"), 3, arithmetic._build_vfredusum_vs_lines, _FLOAT_SEWS, True, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vcompress.vm", "vd, vs2, vs1(mask)", ("vd", "vs2", "vs1-mask"), 3, arithmetic._build_vcompress_vm_lines, _ALL_SEWS, False, False, MaskPolicy.FORBIDDEN, "bit-preserving", "not-applicable"),
        ("vslideup.vi", "vd, vs2, uimm5", ("vd", "vs2", "uimm5"), 3, arithmetic._build_vslideup_vi_lines, _ALL_SEWS, True, False, MaskPolicy.V0_ONLY, "bit-preserving", "not-applicable"),
        ("vid.v", "vd", ("vd",), 1, arithmetic._build_vid_v_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "unsigned-index", "exact-integer"),
        ("vfncvt.f.xu.w", "narrow vd, wide unsigned vs2", ("narrow-vd", "wide-unsigned-vs2"), 2, arithmetic._build_vfncvt_f_xu_w_lines, _WIDE_FLOAT_SEWS, False, False, MaskPolicy.V0_ONLY, "unsigned-integer-to-floating-point", "architectural-frm"),
        ("vfmul.vf", "vd, vs2, fp-rs1", ("vd", "vs2", "fp-rs1"), 3, arithmetic._build_float_elementwise_lines, _FLOAT_SEWS, False, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfmul.vv", "vd, vs2, vs1", ("vd", "vs2", "vs1"), 3, arithmetic._build_float_elementwise_lines, _FLOAT_SEWS, False, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfadd.vv", "vd, vs2, vs1", ("vd", "vs2", "vs1"), 3, arithmetic._build_float_elementwise_lines, _FLOAT_SEWS, False, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
        ("vfneg.v", "vd, vs2", ("vd", "vs2"), 2, arithmetic._build_float_elementwise_lines, _FLOAT_SEWS, False, False, MaskPolicy.V0_ONLY, "sign-injection", "not-applicable"),
        ("vand.vi", "vd, vs2, simm5", ("vd", "vs2", "simm5"), 3, arithmetic._build_integer_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "bit-preserving", "exact-integer"),
        ("vor.vv", "vd, vs2, vs1", ("vd", "vs2", "vs1"), 3, arithmetic._build_integer_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "bit-preserving", "exact-integer"),
        ("vsll.vi", "vd, vs2, uimm5", ("vd", "vs2", "uimm5"), 3, arithmetic._build_integer_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "logical-shift", "exact-integer"),
        ("vsrl.vi", "vd, vs2, uimm5", ("vd", "vs2", "uimm5"), 3, arithmetic._build_integer_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "logical-shift", "exact-integer"),
        ("vsrl.vx", "vd, vs2, rs1", ("vd", "vs2", "rs1"), 3, arithmetic._build_integer_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "logical-shift", "exact-integer"),
        ("vsub.vx", "vd, vs2, rs1", ("vd", "vs2", "rs1"), 3, arithmetic._build_integer_lines, _ALL_SEWS, False, False, MaskPolicy.V0_ONLY, "modular-integer", "exact-integer"),
        ("vmacc.vx", "vd, rs1, vs2", ("vd", "rs1", "vs2"), 3, arithmetic._build_integer_lines, _ALL_SEWS, True, False, MaskPolicy.V0_ONLY, "modular-integer", "exact-integer"),
        ("vmacc.vv", "vd, vs1, vs2", ("vd", "vs1", "vs2"), 3, arithmetic._build_integer_lines, _ALL_SEWS, True, False, MaskPolicy.V0_ONLY, "modular-integer", "exact-integer"),
        ("vwmacc.vv", "wide vd, narrow vs1, narrow vs2", ("wide-vd", "narrow-vs1", "narrow-vs2"), 3, arithmetic._build_integer_lines, frozenset({8, 16, 32}), True, False, MaskPolicy.V0_ONLY, "signed-widen-multiply", "exact-integer"),
        ("vzext.vf2", "vd, half-width vs2", ("vd", "narrow-vs2"), 2, arithmetic._build_integer_lines, frozenset({16, 32, 64}), False, False, MaskPolicy.V0_ONLY, "zero-extension", "exact-integer"),
        ("vmseq.vi", "mask vd, vs2, simm5", ("mask-vd", "vs2", "simm5"), 3, arithmetic._build_mask_immediate_lines, _ALL_SEWS, True, False, MaskPolicy.V0_ONLY, "equality-compare", "exact-integer"),
        ("vfcvt.f.x.v", "vd, signed vs2", ("vd", "signed-vs2"), 2, arithmetic._build_float_conversion_lines, _FLOAT_SEWS, False, False, MaskPolicy.V0_ONLY, "signed-integer-to-floating-point", "architectural-frm"),
        ("vfwcvt.f.f.v", "wide vd, narrow vs2", ("wide-vd", "narrow-vs2"), 2, arithmetic._build_float_conversion_lines, _WIDE_FLOAT_SEWS, False, False, MaskPolicy.V0_ONLY, "floating-point", "architectural-frm"),
    )
    for (
        opcode, form, order, count, builder, sews, reads_old_vd, independent,
        mask_policy, signedness, rounding_policy,
    ) in arithmetic_specs:
        lmuls = _ALL_LMULS
        if opcode in {"vwmacc.vv", "vfwcvt.f.f.v", "vfwmacc.vv", "vfncvt.f.xu.w"}:
            lmuls = frozenset(value for value in lmuls if value <= 4)
        elif opcode == "vzext.vf2":
            lmuls = frozenset(value for value in lmuls if value >= 0.25)
        _register(
            registry,
            opcode=opcode,
            category="arithmetic",
            form=form,
            operand_order=order,
            min_operands=count,
            builder=builder,
            mask_policy=mask_policy,
            sews=sews,
            lmuls=lmuls,
            reads_old_vd=reads_old_vd,
            vtype_independent=independent,
            signedness=signedness,
            rounding_policy=rounding_policy,
        )

    memory_specs = (
        ("vle8.v", "vd, (rs1)", ("vd", "base"), 2, memory._build_narrow_load_lines, "memory-load"),
        ("vle16.v", "vd, (rs1)", ("vd", "base"), 2, memory._build_narrow_load_lines, "memory-load"),
        ("vle64.v", "vd, (rs1)", ("vd", "base"), 2, memory._build_vle64_v_lines, "memory-load"),
        ("vle32.v", "vd, (rs1)", ("vd", "base"), 2, memory._build_vle32_v_lines, "memory-load"),
        ("vse64.v", "vs3, (rs1)", ("vs3", "base"), 2, memory._build_vse64_v_lines, "memory-store"),
        ("vse32.v", "vs3, (rs1)", ("vs3", "base"), 2, memory._build_vse32_v_lines, "memory-store"),
        ("vlse64.v", "vd, (rs1), rs2", ("vd", "base", "byte-stride"), 3, memory._build_vlse64_v_lines, "memory-load"),
        ("vsse64.v", "vs3, (rs1), rs2", ("vs3", "base", "byte-stride"), 3, memory._build_vsse64_v_lines, "memory-store"),
        ("vlse32.v", "vd, (rs1), rs2", ("vd", "base", "byte-stride"), 3, memory._build_vlse32_v_lines, "memory-load"),
        ("vsse32.v", "vs3, (rs1), rs2", ("vs3", "base", "byte-stride"), 3, memory._build_vsse32_v_lines, "memory-store"),
        ("vsseg2e64.v", "tuple vs3, (rs1)", ("tuple-vs3", "base"), 2, memory._build_vsseg2e64_v_lines, "memory-store"),
        ("vssseg2e64.v", "tuple vs3, (rs1), rs2", ("tuple-vs3", "base", "byte-stride"), 3, memory._build_vssseg2e64_v_lines, "memory-store"),
        ("vsseg2e32.v", "tuple vs3, (rs1)", ("tuple-vs3", "base"), 2, memory._build_vsseg2e32_v_lines, "memory-store"),
        ("vssseg2e32.v", "tuple vs3, (rs1), rs2", ("tuple-vs3", "base", "byte-stride"), 3, memory._build_vssseg2e32_v_lines, "memory-store"),
    )
    for opcode, form, order, count, builder, category in memory_specs:
        _register(
            registry,
            opcode=opcode,
            category=category,
            form=form,
            operand_order=order,
            min_operands=count,
            builder=builder,
            mask_policy=MaskPolicy.V0_ONLY,
            signedness=(
                "signed-byte-stride" if "byte-stride" in order else "not-applicable"
            ),
            rounding_policy="not-applicable",
            state_writes=("vreg",) if category == "memory-load" else (),
        )

    for opcode, operand, category, reads, writes in (
        ("vl1r.v", "vd", "memory-load", ("memory", "vlenb"), ("vreg",)),
        ("vl1re8.v", "vd", "memory-load", ("memory", "vlenb"), ("vreg",)),
        ("vl1re32.v", "vd", "memory-load", ("memory", "vlenb"), ("vreg",)),
        ("vl1re64.v", "vd", "memory-load", ("memory", "vlenb"), ("vreg",)),
        ("vl1re16.v", "vd", "memory-load", ("memory", "vlenb"), ("vreg",)),
        ("vl8re32.v", "vd", "memory-load", ("memory", "vlenb"), ("vreg",)),
        ("vs1r.v", "vs3", "memory-store", ("vreg", "vlenb"), ("memory",)),
        ("vs2r.v", "vs3", "memory-store", ("vreg", "vlenb"), ("memory",)),
        ("vs8r.v", "vs3", "memory-store", ("vreg", "vlenb"), ("memory",)),
    ):
        _register(
            registry, opcode=opcode, category=category, form=f"{operand}, (rs1)",
            operand_order=(operand, "base"), min_operands=2,
            builder=memory._build_whole_register_memory_lines,
            mask_policy=MaskPolicy.FORBIDDEN, sews=frozenset(), vtype_independent=True,
            signedness="bit-preserving", rounding_policy="not-applicable",
            state_reads=reads, state_writes=writes,
        )
    _register(
        registry, opcode="vlm.v", category="memory-load", form="vd-mask, (rs1)",
        operand_order=("vd-mask", "base"), min_operands=2,
        builder=memory._build_vlm_v_lines, mask_policy=MaskPolicy.FORBIDDEN,
        signedness="mask-bits", rounding_policy="not-applicable",
        state_reads=("vl", "vtype", "memory"),
    )

    for eew in (32, 64):
        for prefix, fields in (("vlseg", 2), ("vlsseg", 2), ("vlseg", 4), ("vlseg", 8)):
            strided = prefix == "vlsseg"
            order = ("tuple-vd", "base", "byte-stride") if strided else ("tuple-vd", "base")
            _register(
                registry,
                opcode=f"{prefix}{fields}e{eew}.v",
                category="memory-load",
                form="tuple vd, (rs1), rs2" if strided else "tuple vd, (rs1)",
                operand_order=order,
                min_operands=len(order),
                builder=partial(memory._build_segment_lines, eew=eew, fields=fields, is_strided=strided),
                mask_policy=MaskPolicy.V0_ONLY,
                signedness="signed-byte-stride" if strided else "not-applicable",
                rounding_policy="not-applicable",
            )

    _register_extended_data_specs(registry)
    return registry


def _register_extended_data_specs(registry: HandlerRegistry) -> None:
    """Register the additional integer, floating-point, mask and memory forms."""
    narrow_sews = frozenset({8, 16, 32})
    wide_lmuls = _ALL_LMULS - {8.0}
    vv, vx, vi = ("vd", "vs2", "vs1"), ("vd", "vs2", "rs1"), ("vd", "vs2", "simm5")
    unary, reduction = ("vd", "vs2"), ("vd-m1", "vs2-lmul", "vs1-m1")

    def add(opcode, order, builder, *, category="arithmetic", policy=MaskPolicy.V0_ONLY,
            signedness="bit-preserving", rounding="not-applicable", **contract):
        _register(
            registry, opcode=opcode, category=category, form=", ".join(order), operand_order=order,
            min_operands=len(order), builder=builder, mask_policy=policy, signedness=signedness,
            rounding_policy=rounding, **contract,
        )

    for opcodes, order in (
        (("vmax.vv", "vmin.vv", "vmul.vv", "vsub.vv", "vand.vv"), vv),
        (("vmax.vx", "vmul.vx", "vrem.vx", "vand.vx"), vx),
        (("vsra.vi",), ("vd", "vs2", "uimm5")),
        (("vneg.v",), unary),
    ):
        for opcode in opcodes:
            add(opcode, order, integer._build_elementwise_lines, rounding="exact-integer")

    for opcodes, order, old_vd in (
        (("vwaddu.vv", "vwadd.vv", "vwsubu.vv", "vwmul.vv"), ("wide-vd", "narrow-vs2", "narrow-vs1"), False),
        (("vwaddu.wv", "vwsub.wv", "vwadd.wv"), ("wide-vd", "wide-vs2", "narrow-vs1"), False),
        (("vwmulu.vx", "vwmul.vx"), ("wide-vd", "narrow-vs2", "rs1"), False),
        (("vwmaccu.vx", "vwmaccsu.vx", "vwmacc.vx"), ("wide-vd", "rs1", "narrow-vs2"), True),
        (("vwcvtu.x.x.v",), ("wide-vd", "narrow-vs2"), False),
    ):
        for opcode in opcodes:
            add(opcode, order, integer._build_wide_lines, sews=narrow_sews, lmuls=wide_lmuls,
                reads_old_vd=old_vd, rounding="exact-integer")
    add("vzext.vf4", ("vd", "narrow-vs2"), integer._build_wide_lines, sews=frozenset({32, 64}),
        lmuls=frozenset(value for value in _ALL_LMULS if value >= 0.5), rounding="exact-integer")
    for opcode, sews in (("vredsum.vs", _ALL_SEWS), ("vwredsum.vs", narrow_sews)):
        add(opcode, reduction, integer._build_reduction_lines, sews=sews,
            reads_old_vd=True, rounding="exact-integer")

    for opcodes, order, sews, lmuls, rounded, clip in (
        (("vnclipu.wi", "vnclip.wi"), ("narrow-vd", "wide-vs2", "uimm5"), narrow_sews, wide_lmuls, True, True),
        (("vnclipu.wx",), ("narrow-vd", "wide-vs2", "rs1"), narrow_sews, wide_lmuls, True, True),
        (("vnsrl.wi", "vnsra.wi"), ("narrow-vd", "wide-vs2", "uimm5"), narrow_sews, wide_lmuls, False, False),
        (("vssra.vi",), ("vd", "vs2", "uimm5"), _ALL_SEWS, _ALL_LMULS, True, False),
        (("vaaddu.vv",), vv, _ALL_SEWS, _ALL_LMULS, True, False),
        (("vsaddu.vx", "vssubu.vx"), vx, _ALL_SEWS, _ALL_LMULS, False, True),
    ):
        for opcode in opcodes:
            add(opcode, order, integer._build_fixed_point_lines, sews=sews, lmuls=lmuls,
                rounding="architectural-vxrm" if rounded else "exact-integer",
                state_reads=("vl", "vtype", "vreg", "vcsr") if rounded or clip else ("vl", "vtype", "vreg"),
                state_writes=("vreg", "vcsr", "vxsat") if clip else ("vreg",))

    for opcodes, order, old_vd, rounding in (
        (("vfsub.vv", "vfdiv.vv"), vv, False, "architectural-frm"),
        (("vfmin.vv", "vfmax.vv"), vv, False, "not-applicable"),
        (("vfsub.vf", "vfadd.vf"), ("vd", "vs2", "fp-rs1"), False, "architectural-frm"),
        (("vfmadd.vf",), ("vd", "fp-rs1", "vs2"), True, "architectural-frm"),
        (("vfmsac.vv",), ("vd", "vs1", "vs2"), True, "architectural-frm"),
        (("vfabs.v",), unary, False, "not-applicable"),
    ):
        for opcode in opcodes:
            add(opcode, order, arithmetic._build_float_elementwise_lines, sews=_FLOAT_SEWS,
                reads_old_vd=old_vd, signedness="floating-point", rounding=rounding)
    for opcode, sews, rounding in (
        ("vfredmin.vs", _FLOAT_SEWS, "not-applicable"),
        ("vfredmax.vs", _FLOAT_SEWS, "not-applicable"),
        ("vfwredosum.vs", _WIDE_FLOAT_SEWS, "architectural-frm"),
        ("vfwredusum.vs", _WIDE_FLOAT_SEWS, "architectural-frm"),
    ):
        add(opcode, reduction, arithmetic._build_vfredosum_vs_lines, sews=sews,
            reads_old_vd=True, signedness="floating-point", rounding=rounding)
    for opcode, order, builder, sews, lmuls in (
        ("vfwadd.wv", ("wide-vd", "wide-vs2", "narrow-vs1"), arithmetic._build_vfwadd_wv_lines, _WIDE_FLOAT_SEWS, wide_lmuls),
        ("vfncvt.f.f.w", ("narrow-vd", "wide-vs2"), arithmetic._build_fp_to_narrow_or_integer_lines, _WIDE_FLOAT_SEWS, wide_lmuls),
        ("vfcvt.x.f.v", unary, arithmetic._build_fp_to_narrow_or_integer_lines, _FLOAT_SEWS, _ALL_LMULS),
    ):
        add(opcode, order, builder, sews=sews, lmuls=lmuls,
            signedness="floating-point", rounding="architectural-frm")

    for opcodes, order, sews in (
        (("vmsne.vi", "vmsgt.vi"), ("mask-vd", "vs2", "simm5"), _ALL_SEWS),
        (("vmslt.vx",), ("mask-vd", "vs2", "rs1"), _ALL_SEWS),
        (("vmsgtu.vv", "vmsltu.vv"), ("mask-vd", "vs2", "vs1"), _ALL_SEWS),
        (("vmfle.vf", "vmfgt.vf"), ("mask-vd", "vs2", "fp-rs1"), _FLOAT_SEWS),
    ):
        for opcode in opcodes:
            add(opcode, order, mask._build_compare_lines, category="mask-compare",
                sews=sews, reads_old_vd=True)
    add("vmsleu.vi", ("mask-vd", "vs2", "simm5"), arithmetic._build_mask_immediate_lines,
        category="mask-compare", reads_old_vd=True, signedness="unsigned-compare")
    for opcode, order in (
        ("vmand.mm", ("mask-vd", "mask-vs2", "mask-vs1")),
        ("vmandn.mm", ("mask-vd", "mask-vs2", "mask-vs1")),
        ("vmmv.m", ("mask-vd", "mask-vs2")),
    ):
        add(opcode, order, mask._build_mask_logic_lines, category="mask-logic",
            policy=MaskPolicy.FORBIDDEN, signedness="mask-bits")
    for opcode, operand in (("vmerge.vxm", "rs1"), ("vmerge.vvm", "vs1")):
        add(opcode, ("vd", "vs2", operand, "v0-mask"), mask._build_merge_lines,
            category="mask-merge", policy=MaskPolicy.FORBIDDEN)
    add("vcpop.m", ("rd", "mask-vs2"), mask._build_popcount_lines, category="mask-scan",
        signedness="mask-bits", state_writes=())

    add("vmv.x.s", ("rd", "vs2-m1"), permutation._build_extract_lines,
        policy=MaskPolicy.FORBIDDEN, state_reads=("vtype", "vreg"), state_writes=())
    add("vmv.v.v", unary, permutation._build_move_lines, policy=MaskPolicy.FORBIDDEN)
    for opcode in ("vslide1up.vx", "vslide1down.vx"):
        add(opcode, vx, permutation._build_slide_one_lines)
    add("vslidedown.vi", ("vd", "vs2", "uimm5"), permutation._build_slide_down_lines)

    for eew in (8, 16):
        for prefix, order, store, strided in (
            ("vse", ("vs3", "base"), True, False),
            ("vlse", ("vd", "base", "byte-stride"), False, True),
        ):
            add(f"{prefix}{eew}.v", order,
                partial(memory._build_narrow_memory_lines, eew=eew, is_store=store, is_strided=strided),
                category="memory-store" if store else "memory-load",
                state_writes=("memory",) if store else ("vreg",))
    for index_eew in (8, 16, 32, 64):
        add(f"vluxei{index_eew}.v", ("vd", "base", "index-vs2"),
            partial(memory._build_indexed_load_lines, index_eew=index_eew), category="memory-load")
    add("vloxseg3ei16.v", ("tuple-vd", "base", "index-vs2"),
        partial(memory._build_indexed_load_lines, index_eew=16, fields=3), category="memory-load")
    for prefix, eew, fields in (
        ("vsseg", 8, 3), ("vsseg", 32, 4), ("vsseg", 64, 4),
        ("vsseg", 32, 8),
        ("vlseg", 8, 3), ("vlseg", 8, 4), ("vlseg", 16, 4), ("vlseg", 16, 8),
        ("vlsseg", 8, 4), ("vlsseg", 8, 6), ("vlsseg", 8, 8),
        ("vssseg", 8, 2), ("vssseg", 8, 4), ("vssseg", 8, 6),
    ):
        store = prefix.startswith("vs")
        strided = prefix in {"vlsseg", "vssseg"}
        order = ("tuple-vs3" if store else "tuple-vd", "base")
        if strided:
            order += ("byte-stride",)
        add(f"{prefix}{fields}e{eew}.v", order, partial(
            memory._build_segment_lines, eew=eew, fields=fields, is_strided=strided, is_store=store,
        ), category="memory-store" if store else "memory-load",
            state_writes=("memory",) if store else ("vreg",))
