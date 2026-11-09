# SPDX-License-Identifier: Apache-2.0
"""Combined-entry semantic model and scope checks, separate from native proof."""
import re

import pytest
from riscv.frontend.parser import AsmParser
from rvv_sbt_rvv1024 import translate
from single_entry_model import execute

BASE=0x80000
GPRS=['zero','ra','sp','gp','tp',*[f't{i}' for i in range(7)],*[f'a{i}' for i in range(8)],*[f's{i}' for i in range(12)]]
FPRS=[*[f'fa{i}' for i in range(8)],*[f'ft{i}' for i in range(12)],*[f'fs{i}' for i in range(12)]]
CALL_GPRS=['ra',*[f't{i}' for i in range(7)],*[f'a{i}' for i in range(8)]]
CALL_FPRS=[*[f'fa{i}' for i in range(8)],*[f'ft{i}' for i in range(12)]]
CASES=[
 ('vmacc.vx v7, t6, v3',16,1),('vmacc.vx v7, sp, v7',16,1),
 ('vand.vi v31, v31, -16',8,0.5),('vsrl.vx v5, v5, t6',8,0.5),
 ('vzext.vf2 v31, v3',16,1),('vadd.vi v11, v11, -4, v0.t',16,1),
 ('vadd.vi v11, v3, -4, v0.t',16,1),('vle8.v v8, (t6)',8,0.5),
 ('vle8.v v8, (sp)',16,1),('vsll.vi v31, v31, 3',8,0.5),
 ('vor.vv v31, v31, v0',8,0.5),('vmacc.vv v31, v31, v0',8,0.5),
 ('vmseq.vi v0, v31, 0',8,0.5),
]
CASES += [(f'vle{eew}.v v8, ({address})',sew,lmul)
          for eew in (16,32,64) for sew,lmul in ((8,0.5),(16,1))
          for address in ('t6','sp')]


def normalized_wrapper(text):
    lines=[]
    for raw in text.splitlines():
        line=raw.split('#',1)[0].strip()
        if not line or line=='ret':
            continue
        if line.startswith('la.tls.ie '):
            lines.append(f'li {line.split()[1].rstrip(",")}, {BASE-0x1000}')
        elif line.startswith('call '):
            assert line=='call    get_simulated_cpu_state_addr@plt'
            lines.extend(f'li {r}, {0xBAD000+i}' for i,r in enumerate(CALL_GPRS+CALL_FPRS))
            lines.append(f'li a0, {BASE}')
        elif line.startswith('fsd '):
            lines.append('sd '+line.split(None,1)[1])
        elif line.startswith('fld '):
            lines.append('ld '+line.split(None,1)[1])
        else:
            lines.append(line)
    return lines


def get_lane(data,lane,width):
    return int.from_bytes(data[lane*width:(lane+1)*width],'little')


def put_lane(data,lane,width,value):
    data[lane*width:(lane+1)*width]=(value&((1<<(width*8))-1)).to_bytes(width,'little')


def oracle(command,sew,vl,raw,registers,memory):
    instruction=AsmParser().parse_string(command)[0]
    op=instruction.opcode
    operands=instruction.operands
    vd=int(operands[0][1:])
    result=bytearray(raw)
    width=sew//8
    old=lambda name:raw[int(name[1:])*32:int(name[1:])*32+128]
    load = re.fullmatch(r'vle(8|16|32|64)\.v',op)
    destination_size = max(32,16*int(load[1])//8) if load else 32
    destination=bytearray(result[vd*32:vd*32+destination_size])
    for lane in range(vl):
        if operands[-1]=='v0.t' and not (raw[lane//8]>>(lane%8))&1:
            continue
        if load:
            load_width=int(load[1])//8
            address=registers[operands[1].strip('()')]+lane*load_width
            destination[lane*load_width:(lane+1)*load_width]=bytes(memory[address+i] for i in range(load_width))
            continue
        if op=='vmseq.vi':
            bit=int(get_lane(old(operands[1]),lane,1)==(int(operands[2])&255))
            destination[lane//8]=(destination[lane//8]&~(1<<(lane%8)))|(bit<<(lane%8))
            continue
        if op=='vmacc.vx':
            value=get_lane(old(operands[0]),lane,width)+registers[operands[1]]*get_lane(old(operands[2]),lane,width)
        elif op=='vmacc.vv':
            value=get_lane(old(operands[0]),lane,width)+get_lane(old(operands[1]),lane,width)*get_lane(old(operands[2]),lane,width)
        else:
            value=get_lane(old(operands[1]),lane,1 if op=='vzext.vf2' else width)
            if op=='vand.vi':value&=int(operands[2])
            elif op=='vsrl.vx':value>>=registers[operands[2]]&(sew-1)
            elif op=='vsll.vi':value<<=int(operands[2])&(sew-1)
            elif op=='vor.vv':value|=get_lane(old(operands[2]),lane,width)
            elif op=='vadd.vi':value+=int(operands[2])
            elif op!='vzext.vf2':raise AssertionError(op)
        put_lane(destination,lane,width,value)
    result[vd*32:vd*32+destination_size]=destination
    return result


def vector_machine():
    vectors={f'v{i}':bytearray([0xD3]*128) for i in range(32)}
    committed=False
    def step(op,operands,registers,memory,csrs):
        nonlocal committed
        vl=csrs['vl'];sew=8<<((csrs['vtype']>>3)&7);width=sew//8
        load=re.fullmatch(r'vle(8|16|32|64)\.v',op)
        store=re.fullmatch(r'vse(8|16|32|64)\.v',op)
        if load or op=='vlm.v':
            assert len(operands)==2,'Only unmasked loads are supported by this model'
            assert not committed,'An input load occurred after output commit'
            count=(vl+7)//8 if op=='vlm.v' else vl*(int(load[1])//8)
            address=registers[operands[1].strip('()')]
            vectors[operands[0]][:count]=bytes(memory[address+i] for i in range(count))
            if csrs['vtype']&64 and op!='vlm.v':vectors[operands[0]][count:]=bytes([255])*(128-count)
            return
        if store:
            assert len(operands)==2,'Only unmasked stores are supported by this model'
            count=vl*(int(store[1])//8);address=registers[operands[1].strip('()')]
            for i in range(count):memory[address+i]=vectors[operands[0]][i]
            committed=True
            return
        destination=vectors[operands[0]]
        before={name:bytes(data) for name,data in vectors.items()}
        for lane in range(vl):
            if operands[-1]=='v0.t' and not (before['v0'][lane//8]>>(lane%8))&1:continue
            if op=='vmseq.vi':
                bit=int(get_lane(before[operands[1]],lane,1)==(int(operands[2])&255))
                destination[lane//8]=(destination[lane//8]&~(1<<(lane%8)))|(bit<<(lane%8));continue
            if op=='vmacc.vx':value=get_lane(before[operands[0]],lane,width)+registers[operands[1]]*get_lane(before[operands[2]],lane,width)
            elif op=='vmacc.vv':value=get_lane(before[operands[0]],lane,width)+get_lane(before[operands[1]],lane,width)*get_lane(before[operands[2]],lane,width)
            else:
                value=get_lane(before[operands[1]],lane,1 if op=='vzext.vf2' else width)
                if op=='vand.vi':value&=int(operands[2])
                elif op=='vsrl.vx':value>>=registers[operands[2]]&(sew-1)
                elif op=='vsll.vi':value<<=int(operands[2])&(sew-1)
                elif op=='vor.vv':value|=get_lane(before[operands[2]],lane,width)
                elif op=='vadd.vi':value+=int(operands[2])
                elif op!='vzext.vf2':raise AssertionError(op)
            put_lane(destination,lane,width,value)
    return step


@pytest.mark.parametrize('mode',['raw','helper'])
@pytest.mark.parametrize('command,sew,lmul',CASES)
@pytest.mark.parametrize('vl',range(17))
def test_raw_and_helper_complete_payload_and_register_contract(mode,command,sew,lmul,vl):
    initial={name:0x123400+i*29 for i,name in enumerate(GPRS+FPRS)}
    initial.update(zero=0,sp=0xC0020,t6=0xA0037,tp=0x1000)
    raw=bytes((i*73+(i//32)*19+vl*7)&255 for i in range(1024))
    memory={BASE+i:value for i,value in enumerate(raw)}
    memory.update({BASE+0x1000:0,BASE+0x1018:vl%8,BASE+0x1020:vl,BASE+0x1028:0xC8,BASE+0x1030:32})
    for address in (initial['t6'],initial['sp']):
        memory.update({address+i:(i*31+17)&255 for i in range(128)})
    expected=oracle(command,sew,vl,raw,initial,memory)
    options={'raw':True} if mode=='raw' else {'state_base_mode':'helper'}
    output=translate(AsmParser().parse_string(command),init_vtype=f'sew={sew},lmul={lmul},tu,mu',text_only=True,**options)
    csrs={'vlenb':128,'vcsr':(vl+3)%8,'vstart':19,'vl':127,'vtype':1<<63,'fcsr':0x6F}
    trapped,registers,after,csr=execute(normalized_wrapper(output),initial,memory,csrs,vector_step=vector_machine())
    assert not trapped
    assert bytes(after[BASE+i] for i in range(1024))==expected
    assert {r:registers[r] for r in GPRS+FPRS}==initial
    assert {a:after[a] for a in memory if not BASE<=a<BASE+1024}=={a:v for a,v in memory.items() if not BASE<=a<BASE+1024}
    assert csr['vcsr']==vl%8 and csr['vstart']==0 and csr['fcsr']==0x6F
