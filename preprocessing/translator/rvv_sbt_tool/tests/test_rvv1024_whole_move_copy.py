# SPDX-License-Identifier: Apache-2.0
"""Whole-source-group moves preserve exact bytes independently of source VL."""
import re

import pytest

from riscv.frontend.parser import AsmParser
from rvv_sbt_rvv1024 import translate
from single_entry_model import execute
from test_single_entry_combined import BASE, FPRS, GPRS, normalized_wrapper, vector_machine


@pytest.mark.parametrize('factor,vd,vs', (
    (1,31,30), (1,31,31), (2,28,30), (2,30,30),
    (4,24,28), (4,28,28), (8,24,0),
))
@pytest.mark.parametrize('vl', (0,1,16,255))
@pytest.mark.parametrize('mode', ('raw','helper'))
def test_whole_move_copies_complete_group_independent_of_source_vl(factor,vd,vs,vl,mode):
    command=f'vmv{factor}r.v v{vd}, v{vs}'
    options={'raw':True} if mode=='raw' else {'state_base_mode':'helper'}
    output=translate(AsmParser().parse_string(command),init_vtype='sew=16,lmul=1',text_only=True,**options)
    assert '# 源 CSR.vl\n' not in output
    data_ops = re.findall(r'^\s*(v[ls]e(?:8|16|32|64)\.v)\s',output,re.M)
    assert len(data_ops)==2
    assert data_ops[0].startswith('vle') and data_ops[1].startswith('vse')
    assert data_ops[0][3:]==data_ops[1][3:]
    registers={name:0x123400+i*29 for i,name in enumerate(GPRS+FPRS)}
    registers.update(zero=0,sp=0xC0020,t6=0xA0037,tp=0x1000)
    raw=bytes((i*73+(i//32)*19+vl*7)&255 for i in range(1024))
    memory={BASE+i:value for i,value in enumerate(raw)}
    memory.update({BASE-8:0x12345678,BASE+1024:0x87654321,BASE+0x1000:0,
                   BASE+0x1018:5,BASE+0x1020:vl,BASE+0x1028:(1<<63)|255,BASE+0x1030:32})
    expected=dict(memory)
    for index in range(32*factor):
        expected[BASE+vd*32+index]=memory[BASE+vs*32+index]
    csr={'vlenb':128,'vcsr':2,'vstart':19,'vl':127,'vtype':1<<63,'fcsr':0x6f}
    trapped,after_registers,after_memory,after_csr=execute(normalized_wrapper(output),registers,memory,csr,vector_step=vector_machine())
    assert not trapped
    assert {address:after_memory[address] for address in memory}==expected
    assert {name:after_registers[name] for name in GPRS+FPRS}==registers
    assert after_csr['vcsr']==5 and after_csr['vstart']==0 and after_csr['fcsr']==csr['fcsr']


@pytest.mark.parametrize('factor', (1,2,4,8))
@pytest.mark.parametrize('vstart', (1,15,16,255))
def test_whole_move_retains_nonzero_source_vstart_rejection(factor,vstart):
    from test_single_entry_prefetch import lower
    result=lower(f'vmv{factor}r.v v8, v16','sew=16,lmul=1')
    memory={BASE+0x1000:vstart,BASE+0x1030:32}
    csr={'vlenb':128,'vcsr':2,'vstart':19,'vl':127,'vtype':1<<63,'fcsr':0x6f}
    def forbid_data(*args):
        raise AssertionError('Rejected whole move reached a vector data operation')
    trapped,_,after_memory,after_csr=execute(result.assembly_lines,{'t6':BASE},memory,csr,vector_step=forbid_data)
    assert trapped and after_memory==memory and after_csr==csr
