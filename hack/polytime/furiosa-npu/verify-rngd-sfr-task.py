#!/usr/bin/env python3
"""Check directly generated SFR task control flow with synthetic TUC MMIO.

This verifies submission/address/lifetime and readback control, not hardware SFR writes.
Requires Unicorn. Input comes from task::load_fetch_mode_probe or load_fetch_mode_readback_probe.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X15


def verify(path):
    code=path.read_bytes()
    assert len(code) in (176,196)
    readback=len(code)==196
    mode=(struct.unpack_from('<I',code,36)[0]>>5)&0xffff
    assert mode<=3
    if readback:
        assert struct.unpack_from('<I',code,160)[0]==0x7100001f|(mode<<10)
    cases=[]
    for tail in (0,1,63):
        for scenario in (('complete','busy','timeout','high_stack','mismatch') if readback else ('complete','busy','timeout','high_stack')):
            uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
            base=0x200000; mmio=0xc000000
            stack=0x1350000 if scenario=='high_stack' else 0x350000
            uc.mem_map(base,4096);uc.mem_write(base,code)
            uc.mem_map(mmio,4096)
            if readback:
                uc.mem_map(0xe000000,8192)
                uc.mem_write(0xe001000,bytes([mode^1 if scenario=='mismatch' else mode]))
            uc.mem_map(stack,65536)
            uc.mem_map(0x11000,4096)
            sp=stack+65536
            uc.reg_write(UC_ARM64_REG_SP,sp)
            head=(tail+1)%64 if scenario=='busy' else tail
            uc.mem_write(mmio+0x20,struct.pack('<Q',head))
            uc.mem_write(mmio+0x28,struct.pack('<Q',tail))
            writes=[]
            def write(_uc,_access,address,size,value,_user):
                assert (sp-16<=address and address+size<=sp) or address in (mmio+0x200,mmio+0x100+tail*4,mmio+0x28)
                writes.append((address,size,value))
                if address==mmio+0x28 and scenario in ('complete','mismatch'):
                    uc.mem_write(mmio+0x20,struct.pack('<Q',value))
            uc.hook_add(UC_HOOK_MEM_WRITE,write)
            shortened=[False]
            def bounded(_uc,address,size,_user):
                assert base<=address and address+size<=base+len(code)
                if address==base+108 and not shortened[0]:
                    assert uc.reg_read(UC_ARM64_REG_X15)==0x100000
                    uc.reg_write(UC_ARM64_REG_X15,8);shortened[0]=True
            uc.hook_add(UC_HOOK_CODE,bounded)
            uc.emu_start(base,0x110c0,count=1000)
            assert uc.reg_read(UC_ARM64_REG_PC)==0x110c0
            status={'complete':0,'busy':1,'timeout':2,'high_stack':3,'mismatch':4}[scenario]
            assert uc.reg_read(UC_ARM64_REG_X0)==status
            assert uc.reg_read(UC_ARM64_REG_SP)==sp
            if scenario in ('busy','high_stack'):
                assert writes==[]
            else:
                assert writes==[(sp-16,8,mode),(mmio+0x200,8,(0xff1000<<32)|(1<<24)|(sp-16)),
                                (mmio+0x100+tail*4,4,4<<25),(mmio+0x28,8,(tail+1)%64)]
            cases.append({'tail':tail,'scenario':scenario,'status':status,'writes':len(writes)})
    return {'readback':readback,'mode':mode,'task_sha256':hashlib.sha256(code).hexdigest(),'cases_passed':len(cases),'cases':cases,
            'hardware_verified':False,'limitations':'Synthetic queue completion; timeout budget shortened to 8 iterations. No SFR semantics emulated.'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('task',type=Path)
    print(json.dumps(verify(p.parse_args().task),indent=2))
