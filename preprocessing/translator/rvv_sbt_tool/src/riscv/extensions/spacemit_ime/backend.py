"""A100 IME backend profile, lowering context and instruction registry."""

from dataclasses import dataclass, replace
from typing import Callable

from riscv.frontend.model import RVInstruction
from riscv.extensions.rvv.translation.contracts import BackendProfile, InstructionSpec
from riscv.extensions.rvv.translation.specs import HandlerRegistry
from .integer import integer_specs
from .rearrange import rearrange_specs
from .sparse import sparse_specs
from .scaled import scaled_specs
from .floating_dot import floating_specs

PROFILE = BackendProfile(
    name="spacemit-a100-ime-to-rvv1024",
    source_vlenb=128,
    target_vlenb=128,
    fallback_policy="raise",
    preflight_policy="strict",
    runtime_vtype_dispatch=False,
)


@dataclass(frozen=True)
class NativeContext:
    """Only native lowering inputs; deliberately no simulated-state layout."""

    instruction: RVInstruction
    new_label: Callable[[str], str]
    spec: InstructionSpec | None = None
    float_format: str | None = None

    def with_spec(self, spec: InstructionSpec) -> "NativeContext":
        return replace(self, spec=spec)


REGISTRY = HandlerRegistry()
for specs in (integer_specs(), rearrange_specs(), sparse_specs(), scaled_specs(), floating_specs()):
    for spec in specs:
        REGISTRY.register(spec)
