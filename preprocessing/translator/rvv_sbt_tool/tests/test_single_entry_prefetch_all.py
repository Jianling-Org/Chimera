# SPDX-License-Identifier: Apache-2.0
import re

import pytest

from test_single_entry_prefetch import (
    lower,
    test_prefetch_restores_every_cold_csr_combination_before_vector_data as check_prefix,
    test_prefetch_uses_declared_clobbers_and_one_source_vl_load as check_descriptor,
    test_prefetch_keeps_guest_scalar_aliases_and_balanced_spills as check_aliases,
)


CASES = (
    ("vzext.vf2 v8,v16", "sew=16,lmul=1", 0xce),
    ("vadd.vi v8,v8,-4,v0.t", "sew=16,lmul=1", 0x0e),
    ("vadd.vi v8,v16,-4,v0.t", "sew=16,lmul=1", 0x0e),
    ("vle8.v v8,(a0)", "sew=8,lmul=0.5", 5),
    ("vle8.v v8,(a0)", "sew=16,lmul=1", 14),
)


@pytest.mark.parametrize("command,shape,target_vtype", CASES)
@pytest.mark.parametrize("source_vlenb,hardware_vlenb,source_start", (
    (32, 128, 0), (32, 128, 1), (31, 128, 0), (32, 127, 0), (128, 32, 16),
))
def test_extended_prefix_keeps_vcsr_vstart_and_explicit_policy(command, shape, target_vtype, source_vlenb, hardware_vlenb, source_start):
    check_prefix(command, shape, target_vtype, source_vlenb, hardware_vlenb, source_start)


@pytest.mark.parametrize("command,shape,target_vtype", CASES)
def test_extended_producers_keep_explicit_descriptor(command, shape, target_vtype):
    check_descriptor(command, shape, target_vtype)


@pytest.mark.parametrize("address", ("t6", "sp", "t0", "t1"))
@pytest.mark.parametrize("shape", ("sew=8,lmul=0.5", "sew=16,lmul=1"))
def test_extended_load_preserves_guest_address(address, shape):
    check_aliases(f"vle8.v v8,({address})", shape)


@pytest.mark.parametrize("source", ("v8", "v16"))
def test_masked_add_preserves_inactive_lanes_and_old_destination(source):
    output = "\n".join(lower(f"vadd.vi v8,{source},-4,v0.t", "sew=16,lmul=1").assembly_lines)
    assert re.search(r"vsetvli zero,\s*\w+,\s*e16,\s*mf4,\s*tu,\s*mu", output)
    assert "ta, ma" not in output
    assert len(re.findall(r"(?m)^\s*vle16\.v\s", output)) == (1 if source == "v8" else 2)
    assert re.search(r"(?m)^\s*vlm\.v\s+v0,", output)
    assert re.search(r"(?m)^\s*vadd\.vi[^\n]*v0\.t$", output)
