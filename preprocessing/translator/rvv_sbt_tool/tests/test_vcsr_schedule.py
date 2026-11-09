# SPDX-License-Identifier: Apache-2.0
import re

import pytest

from test_single_entry_prefetch import lower
from single_entry_model import execute


CASES = (
    ("vmacc.vx v30,a1,v5", "sew=16,lmul=1"),
    ("vand.vi v31,v27,15", "sew=8,lmul=0.5"),
    ("vsrl.vx v5,v5,t0", "sew=8,lmul=0.5"),
    ("vadd.vi v8,v8,-4,v0.t", "sew=16,lmul=1"),
    ("vzext.vf2 v8,v16", "sew=16,lmul=1"),
    ("vle8.v v8,(a0)", "sew=8,lmul=0.5"),
    ("vle8.v v8,(a0)", "sew=16,lmul=1"),
)


@pytest.mark.parametrize("command,shape", (
    ("vadd.vv v8,v16,v24", "sew=32,lmul=1"),
    ("vwmacc.vv v8,v16,v24", "sew=16,lmul=1"),
    ("vnclip.wi v8,v16,1", "sew=16,lmul=1"),
    ("vse32.v v8,(a0)", "sew=32,lmul=1"),
))
def test_general_forms_restore_vcsr_before_any_data_access(command, shape):
    result = lower(command, shape)
    base = 0x40000
    for source_vcsr in range(8):
        for hardware_vcsr in range(8):
            memory = {base+0x1000:0,base+0x1018:source_vcsr,base+0x1020:7,base+0x1030:32}
            csrs = {'vlenb':128,'vcsr':hardware_vcsr,'vl':128,'vtype':1<<63,'vstart':19,'fcsr':0x6f}
            trapped, registers, after_memory, actual = execute(result.assembly_lines, {'t6':base}, memory, csrs, stop_before_vector_data=True)
            assert not trapped and after_memory == memory and registers['t6'] == base
            assert actual['vcsr'] == source_vcsr and actual['vstart'] == 0 and actual['fcsr'] == 0x6f


@pytest.mark.parametrize("command,shape", CASES)
def test_vcsr_values_remain_distinct_until_conditional_restore(command, shape):
    result = lower(command, shape)
    output = '\n'.join(result.assembly_lines)
    actual = re.search(r'(?m)^\s*csrr\s+(\w+),\s*vcsr$', output)
    source = re.search(r'(?m)^\s*ld\s+(\w+),\s*24\((\w+)\).*CSR.vcsr$', output)
    assert actual and source and actual[1] != source[1]
    assert source[2] in {actual[1], source[1]}
    if actual[1] == source[2]:
        assert source.end() < actual.start()
    branch = re.search(rf'beq\s+{actual[1]},\s*{source[1]},\s*(\S+)',output)
    restore = re.search(rf'csrw\s+vcsr,\s*{source[1]}\b',output)
    assert branch and restore
    assert max(actual.end(), source.end()) < branch.start() < restore.start()
    assert restore.end() < output.index(branch[1] + ':')
    assert {actual[1],source[1]} == result.clobbered_gprs
    assert output.index('CSR.vstart') < actual.start()
    assert len(re.findall(r'(?m)^\s*csrw\s+vcsr,',output)) == 1
