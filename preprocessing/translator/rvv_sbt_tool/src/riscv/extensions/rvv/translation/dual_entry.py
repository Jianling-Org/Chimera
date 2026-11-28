# SPDX-License-Identifier: Apache-2.0
"""Cold external reentry and backend-proven internal entry graphs."""

import re

from riscv.codegen.control_flow import ControlFlowContext
from riscv.frontend.model import CFGEdgeKind
from riscv.frontend.text_index import TextProgramIndex
from riscv.extensions.rvv.analysis.config import StateTracker
from riscv.extensions.rvv.runtime.layout import SimulatedStateLayout
from riscv.extensions.rvv.translation.emitter import ProgramEmitter


_PURE_SCALARS = frozenset("""
add addi addiw addw sub subw sll slli sllw slliw srl srli srlw srliw
sra srai sraw sraiw slt slti sltu sltiu and andi or ori xor xori lui
mul mulh mulhsu mulhu mulw div divu divw divuw rem remu remw remuw
li mv neg negw not sext.w sext.b sext.h zext.b zext.h zext.w
seqz snez sltz sgtz nop ld lw lwu lh lhu lb lbu flh flw fld
beq bne blt bge bltu bgeu beqz bnez blez bgez bltz bgtz bgt ble bgtu bleu j ret
""".split())
_STORES = frozenset({"sb", "sh", "sw", "sd", "fsh", "fsw", "fsd"})
_DIRECT_EDGES = frozenset({CFGEdgeKind.CONDITIONAL_BRANCH, CFGEdgeKind.UNCONDITIONAL_JUMP})
_NATIVE_SCALARS = frozenset("""
add addi addiw addw sub subw and andi or ori xor xori lui auipc
sll slli sllw slliw srl srli srlw srliw sra srai sraw sraiw slt slti sltu sltiu
mul mulh mulhsu mulhu mulw div divu divw divuw rem remu remw remuw
""".split())
_NATIVE_MEMORY = frozenset("ld lw lwu lh lhu lb lbu sd sw sh sb fld flw flh fsd fsw fsh".split())


def _instruction_size_upper_bound(line):
    code = line.split("#", 1)[0].strip()
    if not code:
        return 0
    if ";" in code:
        return 32
    if code.startswith(".") or code.endswith(":"):
        return 0
    opcode, _, operands = code.partition(" ")
    if opcode in _NATIVE_SCALARS:
        return 4
    if opcode in _NATIVE_MEMORY:
        address = operands.rsplit(",", 1)[-1].strip()
        # Symbol-address loads/stores can be pseudos; only immediate(base)
        # forms have a fixed single-instruction encoding.
        match = re.fullmatch(r"(-?(?:0[xX][0-9a-fA-F]+|[0-9]+))\([a-zA-Z][a-zA-Z0-9]*\)", address)
        if match:
            offset = int(match[1], 16 if "x" in match[1].lower() else 10)
            if -2048 <= offset <= 2047:
                return 4
    return 32


class DualEntryProgramEmitter(ProgramEmitter):
    """Keep external entries independent while reusing proven internal state."""

    def _eligible(self, context, function, raw):
        if raw or self.vector_block.state_access.state_base_mode != "initial-exec":
            return False
        instructions = function.instructions
        if len(instructions) < 2:
            return False
        addresses = {insn.address for insn in instructions}
        if addresses & context.options.long_jump_sites:
            return False
        analysis = context.analysis.for_function(function.start_addr)
        cfg = analysis.structure.cfg
        if cfg.unknown_exit:
            return False
        registry = self._entry_dispatcher(False, context).registry
        data_vectors = 0
        for insn in instructions:
            spec = registry.get(insn.opcode)
            if spec is not None:
                data_vectors += spec.category not in {"config", "csr", "csr-read", "csr-write"}
            elif insn.opcode not in _PURE_SCALARS | _STORES:
                return False
            for edge in cfg.edges_for_source(insn.address):
                if edge.kind in _DIRECT_EDGES and edge.target_address not in addresses:
                    return False
                if edge.kind in {CFGEdgeKind.DIRECT_CALL, CFGEdgeKind.INDIRECT_CALL,
                                 CFGEdgeKind.TAIL_CALL, CFGEdgeKind.INDIRECT_JUMP}:
                    return False
        return data_vectors >= 2

    def _dual(self, *, context, function, name, init_vtype, text_only,
              tls_state, program_mode, lib_name="main"):
        analysis = context.analysis.for_function(function.start_addr)
        cfg = analysis.structure.cfg
        safe_name = self.control_flow.sanitize_symbol_component(name)

        def label(address, ready):
            if program_mode:
                return (self.warm_prefix if ready else "branch_j_target_") + f"{address:x}"
            return f".L{safe_name}_{'warm' if ready else 'cold'}_{address:x}"

        counters_before = dict(context.session.label_counters)
        lines = []
        if not text_only:
            lines.extend((f"    .globl  {name}", f"    .type   {name}, @function"))
            if program_mode:
                lines.append(f"    .protected {name}")
        lines.extend((name + ":", f"    j {label(function.instructions[0].address, False)}"))
        source_labels = self.control_flow.build_local_label_map(function, name)
        for ready in (True, False):
            dispatcher = self._entry_dispatcher(ready, context)
            state = StateTracker(vlenb=context.backend_profile.source_vlenb)
            allocator = SimulatedStateLayout()
            if init_vtype:
                state.apply_init_vtype(init_vtype)
            for index, insn in enumerate(function.instructions):
                if not ready:
                    for original in insn.labels:
                        if original == function.name:
                            continue
                        if original.isdigit():
                            original = self.control_flow.translated_local_label(function.name, original, insn.address)
                        elif program_mode:
                            original = source_labels.get(original, original)
                        lines.append(original + ":")
                lines.append(label(insn.address, ready) + ":")
                if program_mode:
                    lines.append(f"    # 原偏移: 0x{insn.address:x}")
                # Share the current return dispatcher and its no-link metadata.
                if program_mode and ready and insn.opcode == "ret":
                    lines.extend((f"    j {label(insn.address, False)}", ""))
                    continue
                if self.vtype_dispatch.handles(insn, dispatcher):
                    result = self.vtype_dispatch.dispatch(
                        insn, state, allocator, dispatcher,
                        instruction_analysis=analysis.at(insn.address),
                        profile=context.backend_profile, session=context.session,
                        fallback_policy=context.backend_profile.fallback_policy,
                    )
                    spec = dispatcher.registry.get(insn.opcode)
                    next_ready = bool(result.is_lowered and spec is not None
                                      and self._outgoing_ready(spec, result.semantic_outputs, ready))
                    lines.extend(self.vector_block.wrap(insn, result, tls_state=tls_state))
                else:
                    next_ready = (ready and insn.opcode in _PURE_SCALARS
                                  and not (insn.operands and str(insn.operands[0]) in {"tp", "x4"}))
                    operands = list(insn.operands)
                    target_index = TextProgramIndex.target_operand_index(insn)
                    targets = [edge.target_address for edge in cfg.edges_for_source(insn.address)
                               if edge.kind in _DIRECT_EDGES]
                    if targets:
                        if target_index is None or len(targets) != 1:
                            raise ValueError(f"ambiguous reverse entry edge at {insn.address:#x}")
                        operands[target_index] = label(targets[0], next_ready)
                    if program_mode:
                        if context.options.emit_jump_site_markers and insn.opcode == "j" and not ready:
                            lines.append(f"chimera_j_site_{insn.address:x}:")
                        lines.extend(self.control_flow.emit_program_scalar(
                            insn, operands=operands,
                            base_delta_symbol=self.control_flow.original_base_symbol_name(lib_name),
                            context=ControlFlowContext(context.analysis.structure, context.options),
                            active_long_jump_veneers={},
                            emit_indirect_sites=not text_only,
                        ))
                    else:
                        lines.extend(self.control_flow.emit_scalar_instruction(insn, operands))
                fallthrough = any(edge.kind == CFGEdgeKind.FALLTHROUGH
                                  for edge in cfg.edges_for_source(insn.address))
                if index + 1 < len(function.instructions) and fallthrough and next_ready != ready:
                    lines.append(f"    j {label(function.instructions[index + 1].address, next_ready)}")
                lines.append("")
            if function.instructions[-1].opcode not in {"ret", "j"}:
                lines.append("    ret")
        if not text_only:
            lines.append(f"    .size {name}, .-{name}")

        # Only known native scalar forms use their four-byte encoding bound.
        # Branches, li, and unknown/pseudo instructions retain the original
        # eight-instruction bound; all cross-entry JALs must still be local.
        upper_bound = sum(_instruction_size_upper_bound(line) for line in lines)
        if upper_bound >= (1 << 20) - 64:
            context.session.label_counters.clear()
            context.session.label_counters.update(counters_before)
            return None
        return "\n".join(lines) + "\n"

    def emit_function(self, *, context, function, state_factory, allocator_factory,
                      dispatcher_factory, text_only=False, func_name="translated_func",
                      raw=False, tls_state=True):
        if self._eligible(context, function, raw):
            result = self._dual(context=context, function=function, name=func_name,
                                init_vtype=context.prepared.init_vtype, text_only=text_only,
                                tls_state=tls_state, program_mode=False)
            if result is not None:
                return ("    .text\n\n" if not text_only else "") + result
        return super().emit_function(
            context=context, function=function, state_factory=state_factory,
            allocator_factory=allocator_factory, dispatcher_factory=dispatcher_factory,
            text_only=text_only, func_name=func_name, raw=raw, tls_state=tls_state,
        )


    def _emit_translated_function(
        self, context, function, state, allocator, dispatcher,
        cross_function_veneers, program_context, text_only=False,
        init_vtype=None, lib_name="main", tls_state=True,
    ):
        # Incoming saved-frame jumps need the generic restoration veneers.
        needs_veneer = any(
            self.control_flow.translated_address_label(insn.address) in cross_function_veneers
            for insn in function.instructions
        )
        if (not needs_veneer and function.instructions[-1].opcode in {"ret", "j"}
                and self._eligible(context, function, False)):
            result = self._dual(
                context=context, function=function,
                name=program_context["function_addresses"][function.start_addr],
                init_vtype=init_vtype, text_only=text_only, tls_state=tls_state,
                program_mode=True, lib_name=lib_name,
            )
            if result is not None:
                return result
        return super()._emit_translated_function(
            context=context, function=function, state=state, allocator=allocator,
            dispatcher=dispatcher, cross_function_veneers=cross_function_veneers,
            program_context=program_context, text_only=text_only,
            init_vtype=init_vtype, lib_name=lib_name, tls_state=tls_state,
        )
