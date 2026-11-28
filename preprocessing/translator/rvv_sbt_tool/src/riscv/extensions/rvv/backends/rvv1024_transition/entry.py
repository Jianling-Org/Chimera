"""Per-instruction entry invariants for the reverse backend.

Ready edges require source/target vlenb=32/128, source vstart=0 and hardware
vcsr equal to the committed source vcsr. A ready edge also has a valid target
vtype and zero hardware vstart. When enabled, the vector cache mirrors the
committed source payload, and v7 holds the committed source VL in 64 bits.
Cache-ready edges have target VLMAX=16, configured from the full source VL.
Hardware VL equals source VL when source VL<=16, as required by cached data.
For larger source VL, the legal hardware-selected length is not used as the
source length; canonical state and v7 retain it in full.
The hardware SEW equals the SEW bits of committed source vtype, with TU/MU;
canonical vill therefore selects private e8. Direct cached data may omit vset.
External entries establish these facts from canonical state. Only internal
edges may enter the corresponding ready blocks.
"""

from dataclasses import dataclass

from riscv.extensions.rvv.translation.contracts import HandlerContext


@dataclass(frozen=True, slots=True)
class TransitionContext(HandlerContext):
    entry_ready: bool = False
    cache_enabled: bool = False


@dataclass(frozen=True, slots=True)
class EntryVSet:
    """An active lowering consumes source VL before either GPR is reused."""

    vl_reg: str
    address_reg: str
    sew: int
    lmul_token: str
    active_commit: bool


@dataclass(frozen=True, slots=True)
class EntryVSetResult:
    """Separate the entry-only configuration from its vector data operations."""

    entry_vset: EntryVSet
    body_lines: tuple[str, ...]


def outgoing_ready(spec, semantic_outputs, entry_ready):
    """Only completed, non-store vector operations establish the invariant."""
    if semantic_outputs & {"tp", "x4"}:
        return False
    if spec.category in {"config", "csr-read"}:
        return entry_ready
    if "store" in spec.category or spec.category == "csr-write":
        return False
    return not semantic_outputs
