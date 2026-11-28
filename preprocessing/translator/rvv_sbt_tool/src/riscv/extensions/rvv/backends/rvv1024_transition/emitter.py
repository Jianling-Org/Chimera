# SPDX-License-Identifier: Apache-2.0
"""RVV256 cold reentry and write-through cached internal execution."""

from riscv.extensions.rvv.translation.dual_entry import DualEntryProgramEmitter
from riscv.extensions.rvv.backends.rvv1024_transition.backend import RVV1024Dispatcher
from riscv.extensions.rvv.backends.rvv1024_transition.entry import outgoing_ready


class TransitionProgramEmitter(DualEntryProgramEmitter):
    warm_prefix = "chimera_rvv1024_warm_"
    _outgoing_ready = staticmethod(outgoing_ready)

    def _entry_dispatcher(self, ready, context):
        return RVV1024Dispatcher(entry_ready=ready, cache_enabled=True)
