# SPDX-License-Identifier: Apache-2.0
"""Execution configuration shared with each independent reverse-backend entry."""

from dataclasses import dataclass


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
