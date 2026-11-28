# SPDX-License-Identifier: Apache-2.0
"""TLS spill scheduling preserves guest scalar state and contract boundaries."""
from dataclasses import replace
import re

import pytest

from riscv.extensions.rvv.runtime.access import StateAccessEmitter,STATE_BASE_MARKER
from riscv.extensions.rvv.runtime.contract import LEGACY_OUTPUT_CONTRACT,RVV1024_TO_RVV256,RVV256_TO_RVV1024
from riscv.extensions.rvv.translation.block import VectorBlockEmitter
from riscv.extensions.rvv.translation.contracts import LoweringResult
from riscv.frontend.model import RVInstruction
from test_single_entry_combined import GPRS,FPRS,normalized_wrapper,BASE
from single_entry_model import execute


ROLES=[(False,False),(True,False),(False,True),(True,True)]


def access(contract=RVV256_TO_RVV1024,mode='initial-exec'):
    return StateAccessEmitter(state_base_mode=mode,state_symbol=contract.state_symbol,
      lookup_profile=contract.lookup_profile,non_tls_state_symbol=contract.non_tls_state_symbol)


def synthetic(t6_role,sp_role,fp_output=False):
    t6_in,t6_out=t6_role;sp_in,sp_out=sp_role
    inputs={'a0'};outputs=set()
    body=[f'    addi t0, t6, 64  # {STATE_BASE_MARKER}','    sd a0, 0(t0)','    li t1, 77']
    if not fp_output:
        inputs.add('fa0');body.append('    fsd fa0, 8(t0)')
    else:outputs.add('fa0')
    if t6_in:inputs.add('t6');body.append('    sd t6, 16(t0)')
    if sp_in:inputs.add('sp');body.append('    sd sp, 24(t0)')
    body+=['    fmv.d.x fa0, t1','    fmv.d.x ft0, t1']
    if t6_out:outputs.add('t6');body.append('    li t6, 77')
    if sp_out:
        outputs.add('sp');body.append('    addi sp, sp, 16' if sp_in else '    li sp, 917504')
    return LoweringResult.lowered(body,clobbered_gprs=frozenset({'t0','t1'}),
      clobbered_fprs=frozenset({'fa0','ft0'}),semantic_inputs=frozenset(inputs),
      semantic_outputs=frozenset(outputs),state_reads=frozenset({'vreg'}),state_writes=frozenset({'vreg'}))


def fixture():
    registers={name:0x123400+i*29 for i,name in enumerate(GPRS+FPRS)}
    registers.update(zero=0,sp=0xC0020,t6=0xA0037,tp=0x1000)
    memory={BASE+i*8:0x1234567890+i for i in range(16)}
    return registers,memory,{'fcsr':0x6f,'vcsr':5,'vstart':19,'vl':7,'vtype':0x17,'vlenb':128}


def model_code(lines):
    result=[]
    for line in normalized_wrapper('\n'.join(lines)):
        if line.startswith('fmv.d.x '):line='mv '+line.split(None,1)[1]
        if line.startswith('la '):line='li t6, '+str(BASE)
        result.append(line)
    return result


def spilled(lines):
    return {reg:int(offset) for line in lines
            if (match:=re.match(r'\s*(?:sd|fsd)\s+(\w+),\s*(\d+)\(sp\)$',line))
            for reg,offset in [match.groups()]}


@pytest.mark.parametrize('contract',[LEGACY_OUTPUT_CONTRACT,RVV256_TO_RVV1024,RVV1024_TO_RVV256])
@pytest.mark.parametrize('t6_role',ROLES)
@pytest.mark.parametrize('sp_role',ROLES)
@pytest.mark.parametrize('fp_output',[False,True])
@pytest.mark.parametrize('mode',['initial-exec','helper'])
def test_wrapper_preserves_spill_slots_and_complete_scalar_state(t6_role,sp_role,fp_output,mode,contract):
    result=synthetic(t6_role,sp_role,fp_output)
    instruction=RVInstruction(0,'wrapper_probe','',operands=[])
    emitter=access(contract,mode=mode)
    current=VectorBlockEmitter(emitter).wrap(instruction,result)
    if mode=='helper':assert 'la.tls.ie' not in '\n'.join(current)
    else:
        prefix=next(i for i,line in enumerate(current) if 'la.tls.ie' in line)
        finish=current.index('    add     t6, t6, tp')
        frame=next(i for i,line in enumerate(current) if re.match(r'\s*addi\s+sp, sp, -',line))
        stores=[(i,re.match(r'\s*(?:sd|fsd)\s+(\w+),',line)[1]) for i,line in enumerate(current[:finish]) if re.match(r'\s*(?:sd|fsd)\s+',line)]
        assert frame<prefix<finish
        assert all((i<prefix) == (reg=='t6') for i,reg in stores)
        assert all(i>frame for i,_ in stores)
        assert ('t6' in spilled(current)) == (not t6_role[1] or t6_role[0])
    registers,memory,csr=fixture()
    trapped,after_regs,after_memory,after_csr=execute(model_code(current),registers,memory,csr)
    assert not trapped and after_csr==csr
    expected=dict(registers)
    if t6_role[1]:expected['t6']=77
    if sp_role[1]:expected['sp']=registers['sp']+16 if sp_role[0] else 917504
    if fp_output:expected['fa0']=77
    assert {reg:after_regs[reg] for reg in GPRS+FPRS}==expected
    word=lambda offset:after_memory[BASE+offset]
    assert word(64)==registers['a0']
    if not fp_output:assert word(72)==registers['fa0']
    if t6_role[0]:assert word(80)==registers['t6']
    if sp_role[0]:assert word(88)==registers['sp']


@pytest.mark.parametrize('contract',[LEGACY_OUTPUT_CONTRACT,RVV1024_TO_RVV256,RVV256_TO_RVV1024])
@pytest.mark.parametrize('mode',['initial-exec','helper'])
@pytest.mark.parametrize('tls_state',[False,True])
def test_phase_api_flattens_to_existing_base_load(contract,mode,tls_state):
    current=access(contract,mode)
    prefix,suffix=current.emit_base_load_phases(tls_state=tls_state)
    if not tls_state:
        expected=[f"    la      t6, {contract.non_tls_state_symbol}"]
    elif mode=='helper':
        expected=([f"    li      a0, {contract.lookup_profile}"] if contract.lookup_profile else [])
        expected += ["    call    get_simulated_cpu_state_addr@plt", "    mv      t6, a0"]
    else:
        expected=[f"    la.tls.ie t6, {contract.state_symbol}", "    add     t6, t6, tp"]
    assert [*prefix,*suffix]==current.emit_base_load(tls_state=tls_state)==expected
    eligible=mode=='initial-exec' and tls_state
    assert bool(prefix)==eligible
    if eligible:
        assert prefix==[f'    la.tls.ie t6, {contract.state_symbol}']
        assert suffix==['    add     t6, t6, tp']


@pytest.mark.parametrize('contract',[LEGACY_OUTPUT_CONTRACT,RVV256_TO_RVV1024])
@pytest.mark.parametrize('changes',[{'state_symbol':'different_state'},{'lookup_profile':1},{'non_tls_state_symbol':'different_fixture'}])
def test_contract_must_match_all_three_fields(contract,changes):
    current=replace(access(contract),**changes)
    prefix,suffix=current.emit_base_load_phases()
    assert prefix==[] and suffix==current.emit_base_load()


def test_output_only_t6_without_a_frame_keeps_existing_shape():
    result=LoweringResult.lowered(['    li t6, 77'],semantic_outputs=frozenset({'t6'}),state_reads=frozenset({'vreg'}))
    instruction=RVInstruction(0,'wrapper_probe','',operands=[])
    assert VectorBlockEmitter(access()).wrap(instruction,result)==['    # 块内重新加载 simulated_cpu_state 基地址到 t6',*access().emit_base_load(),'    li t6, 77']


@pytest.mark.parametrize('t6_role',ROLES)
def test_rejection_sees_the_same_frame_and_scalar_state(t6_role):
    result=replace(synthetic(t6_role,(True,False)),assembly_lines=('    ebreak',))
    instruction=RVInstruction(0,'wrapper_probe','',operands=[])
    current=VectorBlockEmitter(access()).wrap(instruction,result)
    registers,memory,csr=fixture()
    trapped,after_regs,after_memory,after_csr=execute(model_code(current),registers,memory,csr)
    assert trapped and after_csr==csr
    assert {address:after_memory[address] for address in memory}==memory
    for register,offset in spilled(current).items():
        assert after_memory[after_regs['sp']+offset]==registers[register]
