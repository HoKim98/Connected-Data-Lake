#!/usr/bin/env python3
"""Check pinned AArch64 commit/handler paths with a simulated interrupt boundary.

Uses pyelftools and Unicorn. Interrupt delivery is supplied by this test;
no hardware completion or NPU inference is established by passing it.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X30, UC_ARM64_REG_PC

DIGEST = 'f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b'
STACK, RETURN, MMIO = 0x20000000, 0x30000000, 0xc000000
COMMIT = [(0x594,0x5d0),(0x5e8,0x64c),(0x6b8,0x710),(0x7e0,0x810),(0x81c,0x8b0),(0x91c,0x930)]
SYNC = [(0x1114,0x1170),(0x1194,0x11a8)]
HANDLER = [(0x2a0,0x310),(0x360,0x398),(0x41c,0x438)]


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified TUC object')
    with path.open('rb') as stream:
        code = ELFFile(stream).get_section_by_name('.text').data()
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0, 8192, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(0, struct.pack('<I', 0xd4200000)*2048)
    for start,end in COMMIT+HANDLER+SYNC:
        uc.mem_write(start, code[start:end])
    for address in [STACK, 0xfc000, 0xff000, MMIO]:
        uc.mem_map(address,4096,UC_PROT_READ|UC_PROT_WRITE)
    uc.mem_map(RETURN,4096,UC_PROT_READ|UC_PROT_EXEC)
    active = COMMIT
    writes = []
    def guard(_uc,address,_size,_user):
        if not any(a <= address < z for a,z in active):
            raise RuntimeError(f'escaped path: {address:#x}')
    def write_guard(_uc,_access,address,size,value,_user):
        if STACK <= address and address+size <= STACK+4096:
            return
        if not any(a <= address and address+size <= a+4096 for a in [0xfc000,0xff000,MMIO]):
            raise RuntimeError(f'unexpected write: {address:#x}')
        writes.append((address,size,value))
    uc.hook_add(UC_HOOK_CODE,guard)
    uc.hook_add(UC_HOOK_MEM_WRITE,write_guard)
    def put(address,value): uc.mem_write(address,struct.pack('<Q',value))
    def get(address): return struct.unpack('<Q',uc.mem_read(address,8))[0]
    def run(start):
        uc.reg_write(UC_ARM64_REG_SP,STACK+2048)
        uc.reg_write(UC_ARM64_REG_X30,RETURN)
        uc.emu_start(start,RETURN,timeout=100000,count=256)
        assert uc.reg_read(UC_ARM64_REG_PC)==RETURN
        assert uc.reg_read(UC_ARM64_REG_SP)==STACK+2048
    rows=[]
    for tail in [0,63,64,0xffffffff]:
        for block in [0,63,64]:
            for address in [STACK,0xfc000,0xff000,MMIO]:uc.mem_write(address,bytes(4096))
            for address,value in [(0xff100,tail),(0xff108,tail),(0xff110,100),(0xff118,104),
                                  (0xff120,block),(0xff128,block),(0xff148,200),(0xff150,202),
                                  (0xff160,4),(0xff168,2),(0xff170,100),(0xff178,200)]:put(address,value)
            uc.reg_write(UC_ARM64_REG_X0,0)
            uc.reg_write(UC_ARM64_REG_X1,STACK+128)
            active=COMMIT
            writes.clear()
            run(0x594)
            next_tail=(tail+1)&0xffffffff
            slot=0xfc000+32*(block&63)
            assert get(0xff110)==100 and get(0xff148)==200
            assert get(slot+8)==4 and get(slot+16)==2
            assert get(0xff170)==104 and get(0xff178)==202
            assert get(0xff160)==0 and get(0xff168)==0
            assert get(0xff108)==next_tail and get(0xff128)==block+1
            assert (MMIO+0x100+4*(tail&63),4,0x24000000) in writes
            assert (MMIO+0x28,8,next_tail&63) in writes
            assert writes.index((slot+8,8,4)) < writes.index((MMIO+0x28,8,next_tail&63))
            commit_writes=list(writes)
            active=HANDLER
            writes.clear()
            run(0x2a0)
            assert get(0xff110)==104 and get(0xff148)==202
            assert get(0xff120)==block+1 and get(0xff100)==next_tail
            rows.append({'tail':tail,'block':block,'commit_writes':commit_writes,'handler_writes':list(writes)})
    sync_rows=[]
    active=SYNC
    for tail in [0,63,64,0xffffffff]:
        for batch_tail in [0,1,32,33]:
            uc.mem_write(0xff000,bytes(4096))
            put(0xff158,tail)
            uc.mem_write(0xffea0,struct.pack('<II',0,batch_tail))
            uc.reg_write(UC_ARM64_REG_X0,tail)
            writes.clear()
            run(0x1114)
            expected=[(0xff108,8,tail)]
            if batch_tail:
                expected.append((0xffd98+8*((batch_tail-1)&31),4,tail))
            else:
                expected.append((MMIO+0x28,8,tail&63))
            assert writes==expected,(writes,expected)
            sync_rows.append({'tail':tail,'batch_tail':batch_tail,'writes':list(writes)})
    return {'tail_sync_cases':sync_rows,'object_sha256':DIGEST,'cases_passed':len(rows),'cases':rows,
            'interrupt_delivery_simulated':True,'compiler_pipeline_invoked':False,'native_inference_verified':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tuc_object',type=Path)
    print(json.dumps(verify(parser.parse_args().tuc_object),indent=2))
