"""RVV256→RVV1024 过渡后端的原生结构化 lowerer。"""

from __future__ import annotations

from riscv.extensions.rvv.instruction import is_vector_instruction, is_config_instruction
from riscv.extensions.rvv.translation.temps import (
    TempRegisterAllocationError, TempRegisterAllocator,
)
from riscv.extensions.rvv.backends.rvv1024_transition import state_view, cache
from riscv.extensions.rvv.backends.rvv1024_transition.entry import (
    EntryVSet, EntryVSetResult, TransitionContext, outgoing_ready,
)
from riscv.extensions.rvv.backends.rvv1024_transition.execution import _emit_execution_vsetvl
from riscv.extensions.rvv.backends.rvv1024_transition.temp_regs import RegisterAllocationError
from riscv.extensions.rvv.backends.rvv1024_transition.lowering_metadata import (
    lowering_metadata,
)
from riscv.extensions.rvv.translation.lowering import AssemblyFragments, lower_assembly_builder
from riscv.extensions.rvv.translation.contracts import (
    HandlerContext,
    InstructionValidationError,
    LoweringDiagnostic,
    LoweringPlan,
    LoweringResult,
    LoweringStatus,
    VStartPolicy,
)


def rvv1024_fallback_result(
    status: LoweringStatus, diagnostic: LoweringDiagnostic
) -> LoweringResult:
    """把结构化拒绝转换为反向过渡路径的 ``ebreak`` 合同。"""

    return LoweringResult.rejected(
        status,
        diagnostic,
        lines=(
            f"# RVV1024 fallback: {diagnostic.message}",
            "# fallback to ebreak",
            "    ebreak",
        ),
        fallback_kind="ebreak",
    )


class TransitionLowerer:
    """执行规格绑定 builder，并在结构化结果冻结前施加迁移 guard。

    guard、vcsr 恢复/写回和 ``vstart`` 清零仍位于 clobber 捕获作用域内；
    prepare 阶段只运行 validator，不会调用本对象或产生任何标签。
    """

    @staticmethod
    def _postprocess(
        context: HandlerContext,
        plan: LoweringPlan,
        fragments: AssemblyFragments,
        *,
        cache_updated: bool = False,
        entry_vset: EntryVSet | None = None,
    ) -> AssemblyFragments:
        """在每个迁移入口施加 profile guard，并维护 vcsr/vstart 写回。"""
        insn = context.instruction
        ready = isinstance(context, TransitionContext) and context.entry_ready
        caching = isinstance(context, TransitionContext) and context.cache_enabled
        lines = list(fragments.body_lines)
        delayed_semantic_result = list(fragments.post_state_lines)
        if not lines:
            return AssemblyFragments((), tuple(delayed_semantic_result))
        if ready and cache_updated:
            # Cached forms only update vector payload and have no scalar result.
            # Their immediate write-through preserves the proven zero source
            # vstart; t6 may already hold the final destination address.
            return AssemblyFragments(tuple(lines), tuple(delayed_semantic_result))
        if ready and (is_config_instruction(insn) or not is_vector_instruction(insn)):
            # Ready config/CSR builders need neither an entry guard nor a data
            # postlude. Do not report unused guard temporaries as clobbers.
            return AssemblyFragments(tuple(lines), tuple(delayed_semantic_result))
        if entry_vset is None:
            temps = TempRegisterAllocator(insn, reserved_gprs=("t6",))
            state_vlenb_reg = temps.alloc_gpr()
            scratch_reg = temps.alloc_gpr()
        else:
            state_vlenb_reg = entry_vset.vl_reg
            scratch_reg = entry_vset.address_reg
        # Each guard comparison value is dead before the next CSR read.
        hardware_vlenb_reg = state_vlenb_reg
        vstart_reg = state_vlenb_reg

        reject_label = context.new_label("profile_reject")
        done_label = context.new_label("profile_ok")
        guarded: list[str] = []
        if not ready:
            guarded.append(f"    # RVV256→RVV1024 迁移 profile guard: {insn.opcode}")
            state_view.emit_profile_guard(
                guarded, state_vlenb_reg, hardware_vlenb_reg, vstart_reg,
                scratch_reg, reject_label,
                require_zero_vstart=plan.spec.vstart_policy is VStartPolicy.REQUIRE_ZERO,
                success_label=done_label,
            )

        # CSR operations preserve vstart; config builders reset it before rd.
        is_data_vector = is_vector_instruction(insn) and not is_config_instruction(insn)
        body_lines = lines
        first_vector = next(
            (line.split()[0] for line in lines if line.lstrip().startswith("v")),
            None,
        )
        if entry_vset is not None:
            if ready:
                state_view.emit_csr_address(guarded, scratch_reg, "vstart")
            vl_offset = state_view.CSR_OFFSETS["vl"] - state_view.CSR_OFFSETS["vstart"]
            guarded.append(f"    ld      {state_vlenb_reg}, {vl_offset}({scratch_reg})       # 源 CSR.vl")
            _emit_execution_vsetvl(
                guarded, state_vlenb_reg, entry_vset.sew, entry_vset.lmul_token,
                active_commit=entry_vset.active_commit,
            )
        if is_data_vector and not ready:
            # A CSR write can serialize execution; equal state needs no write.
            vcsr_offset = state_view.CSR_OFFSETS["vcsr"] - state_view.CSR_OFFSETS["vstart"]
            csr_equal = context.new_label("vcsr_equal")
            guarded.append(f"    csrr    {state_vlenb_reg}, vcsr")
            # The load consumes the CSR page before replacing it with the value.
            guarded.append(f"    ld      {scratch_reg}, {vcsr_offset}({scratch_reg})       # 源 CSR.vcsr")
            guarded.append(f"    beq     {state_vlenb_reg}, {scratch_reg}, {csr_equal}")
            guarded.append(f"    csrw    vcsr, {scratch_reg}        # 恢复源 vxrm/vxsat")
            guarded.append(f"{csr_equal}:")
        if is_data_vector:
            # vset resets vstart before the first data operation.
            if entry_vset is None and first_vector not in {"vsetvli", "vsetivli", "vsetvl"}:
                guarded.append("    csrw    vstart, zero                  # 一期只允许 vstart=0")

        guarded.extend(body_lines)

        if is_data_vector:
            # 非饱和指令不修改 vcsr；保留入口恢复即可保证硬件与状态块一致。
            if "vcsr" in plan.spec.state_writes:
                guarded.append(f"    csrr    {state_vlenb_reg}, vcsr       # 捕获目标执行后的 vcsr")
                state_view.emit_store_csr(guarded, state_vlenb_reg, scratch_reg, "vcsr")
            if "store" not in plan.spec.category and (
                ready or plan.spec.vstart_policy is VStartPolicy.REQUIRE_ZERO
            ):
                # Non-store data builders only commit payload, scalar results,
                # vcsr or FOF vl. None can overwrite canonical vstart.
                guarded.append("    # Guarded zero source vstart remains zero: this lowering cannot write that slot.")
            else:
                state_view.emit_clear_state_vstart(guarded, scratch_reg)

        if caching and is_data_vector and outgoing_ready(
            plan.spec, plan.spec.semantic_outputs(context, plan), ready
        ) and not cache_updated:
            if ready:
                cache.refresh(guarded, context, plan, state_vlenb_reg, scratch_reg)
            else:
                cache.initialize(guarded, state_vlenb_reg, scratch_reg)

        # 客体标量结果若写 t6，必须等状态写回完成后再提交。
        guarded.extend(delayed_semantic_result)
        return AssemblyFragments(tuple(guarded))

    def __call__(
        self, context: HandlerContext, plan: LoweringPlan
    ) -> LoweringResult:
        metadata = lowering_metadata(plan.spec)
        builder = metadata.builder
        if not callable(builder):
            raise TypeError(
                f"{plan.spec.opcode} 的过渡规格缺少 assembly builder"
            )
        cache_updated = False
        entry_vset = None

        def build(bound):
            nonlocal cache_updated, entry_vset
            if isinstance(bound, TransitionContext) and bound.entry_ready and bound.cache_enabled:
                result = cache.emit_cached(bound, plan)
                if result is not None:
                    cache_updated = True
                    return result
            result = builder(bound)
            if isinstance(result, EntryVSetResult):
                entry_vset = result.entry_vset
                return result.body_lines
            return result

        def postprocess(bound, bound_plan, fragments):
            return self._postprocess(
                bound, bound_plan, fragments,
                cache_updated=cache_updated, entry_vset=entry_vset,
            )

        try:
            return lower_assembly_builder(
                context, plan, build, postprocessor=postprocess,
            )
        except (RegisterAllocationError, TempRegisterAllocationError) as exc:
            raise InstructionValidationError(context.instruction, str(exc)) from exc


TRANSITION_LOWERER = TransitionLowerer()


__all__ = ["TRANSITION_LOWERER", "TransitionLowerer", "rvv1024_fallback_result"]
