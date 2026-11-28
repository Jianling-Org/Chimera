# SPDX-License-Identifier: Apache-2.0
"""Only internal ready edges may assume committed source vstart is zero."""

from dataclasses import dataclass

from riscv.extensions.rvv.translation.contracts import HandlerContext, VStartPolicy
from riscv.extensions.rvv.translation.vstart import apply_vstart_policy


@dataclass(frozen=True, slots=True)
class RVV256Context(HandlerContext):
    entry_ready: bool = False


def is_store(spec):
    return spec.category == "memory" and spec.opcode.startswith("vs")


def outgoing_ready(spec, semantic_outputs, entry_ready):
    if semantic_outputs & {"tp", "x4"} or spec.category == "csr" or is_store(spec):
        return False
    return spec.category == "config" or spec.vstart_policy is not VStartPolicy.NOT_APPLICABLE


def finish_instruction(context, plan, fragments):
    if isinstance(context, RVV256Context) and context.entry_ready and plan.spec.category != "csr" and not is_store(plan.spec):
        # Data builders commit vector payload, FOF vl, or vcsr, never vstart.
        # Config builders still establish their own architectural zero state.
        return fragments
    return apply_vstart_policy(context, plan, fragments)
