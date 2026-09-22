#!/usr/bin/env python3
"""Verify channel getter and main-map routing stores as isolated x86 fragments.

Original register-map construction is not executed as a compiler pipeline.
Only the scalar getter and identified store fragments are mapped in Unicorn.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RDI, UC_X86_REG_RAX, UC_X86_REG_RIP

DIGEST='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
STACK, INPUT=0x20000000,0x20003000
FRAGMENTS=[(0x63ada20,0x63ada43),(0x1d5190e,0x1d51926),(0x1d51967,0x1d51996)]


def verify(path):
    assert hashlib.sha256(path.read_bytes()).hexdigest()==DIGEST
    with path.open('rb') as f:
        e=ELFFile(f)
        sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
        rels={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    def read(a,n):
        for base,data in sections:
            if base<=a and a+n<=base+len(data):return data[a-base:a-base+n]
        raise ValueError(hex(a))
    assert rels[0x723c038]==0x63ada20
    # Both route fields use a one-byte, alignment-one Debug vtable.
    assert struct.unpack('<QQ',read(0x71e4990,16))==(1,1)
    assert rels[0x71e49a0]==0x6ca4c70
    assert read(0x1d50832,4)==bytes.fromhex('88442413')
    assert read(0x1d50836,5)==bytes.fromhex('807c241302')
    u=Uc(UC_ARCH_X86,UC_MODE_64)
    for page in sorted({a&~4095 for a,b in FRAGMENTS}):
        u.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        u.mem_write(page,b'\xcc'*4096)
    for a,b in FRAGMENTS:u.mem_write(a,read(a,b-a))
    u.mem_map(STACK,8192,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(INPUT,4096,UC_PROT_READ)
    def guard(u,a,size,_):assert any(lo<=a<hi for lo,hi in FRAGMENTS)
    def writes(u,access,a,size,value,_):assert STACK<=a and a+size<=STACK+8192
    u.hook_add(UC_HOOK_CODE,guard);u.hook_add(UC_HOOK_MEM_WRITE,writes)
    cases=[]
    for channels in [1,2]:
        for topology in range(16):
            for poison in [0x00,0xa5]:
                u.mem_write(STACK,bytes([poison])*8192)
                u.mem_write(INPUT,bytes(4096))
                u.mem_write(INPUT+0x360,struct.pack('<Q',channels))
                u.mem_write(STACK,struct.pack('<Q',0x63ada43))
                u.reg_write(UC_X86_REG_RSP,STACK)
                u.reg_write(UC_X86_REG_RDI,INPUT)
                u.emu_start(0x63ada20,0x63ada43,count=20)
                selector=u.reg_read(UC_X86_REG_RAX)&255
                assert selector==channels-1
                # Getter result is saved at rsp+0x13 by the aggregate builder.
                u.mem_write(STACK+0x13,bytes([selector]))
                u.mem_write(STACK+0x16,bytes([topology]))
                u.reg_write(UC_X86_REG_RSP,STACK)
                u.emu_start(0x1d5190e,0x1d51926,count=20)
                assert u.reg_read(UC_X86_REG_RIP)==0x1d51926
                u.emu_start(0x1d51967,0x1d51996,count=20)
                assert u.reg_read(UC_X86_REG_RIP)==0x1d51996
                observed=[u.mem_read(STACK+0xa00+off,1)[0] for off in [0x58,0x80,0x84]]
                assert observed==[topology|(selector<<4),0,selector]
                # Original padding copies read poison; they are not routing fields.
                assert bytes(u.mem_read(STACK+0xa81,3))==bytes([poison])*3
                cases.append({'channels':channels,'topology':topology,'poison':poison,'routing_bytes':observed})
    return {'driver_sha256':DIGEST,'cases_passed':len(cases),'fragments':[[hex(a),hex(b)] for a,b in FRAGMENTS],
            'field_offsets':[0x58,0x80,0x84],'cases':cases,'compiler_pipeline_invoked':False,
            'native_inference_verified':False,'scope':'Routing fields only; topology metadata and hardware execution excluded.'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('driver',type=Path)
    print(json.dumps(verify(p.parse_args().driver),indent=2))
