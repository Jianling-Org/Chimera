# SPDX-License-Identifier: Apache-2.0
"""Independent cold entries and proven zero-vstart internal execution."""

from riscv.extensions.rvv.translation.dual_entry import DualEntryProgramEmitter
from riscv.extensions.rvv.backends.rvv256.backend import RVV256Dispatcher
from riscv.extensions.rvv.backends.rvv256.entry import outgoing_ready


class RVV256ProgramEmitter(DualEntryProgramEmitter):
    warm_prefix = "chimera_rvv256_warm_"
    _outgoing_ready = staticmethod(outgoing_ready)

    def _entry_dispatcher(self, ready, context):
        return RVV256Dispatcher(
            wide_lmul=context.backend_profile.name == "rvv256-wide", entry_ready=ready,
        )
