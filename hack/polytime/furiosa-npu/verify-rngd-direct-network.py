#!/usr/bin/env python3
"""Verify Direct network metadata using original isolated x86 leaves.

QEMU user mode executes AVX leaf code, not a compiler pipeline. Unicorn
executes the aggregate's scalar log/store fragments with those leaf results.
"""
import argparse
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP
DIGEST='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'


def verify(path):
    assert hashlib.sha256(path.read_bytes()).hexdigest()==DIGEST
    with path.open('rb') as f:
        e=ELFFile(f);sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
    def read(a,n):
        for b,d in sections:
            if b<=a and a+n<=b+len(d):return d[a-b:a-b+n]
        raise ValueError(hex(a))
    # Same niche discriminant dispatches to the named Direct formatter and
    # topology-producing branch; this links the name to the numerical code.
    assert 0x15a45ac+struct.unpack('<i',read(0x15a45ac,4))[0]==0x6c104af
    assert read(0x6c104af,12).hex()=='488d35f35b99faba06000000'
    assert read(0x15a60a9,6)==b'Direct'
    assert 0x15a41e8+struct.unpack('<i',read(0x15a41e8,4))[0]==0x6bed595
    assert read(0x1619240,16)==struct.pack('<QQ',1,1)
    fragments={0x6bed530:read(0x6bed530,0xe6),0x6bdbd90:read(0x6bdbd90,0xc0),
               0x15a41e8:read(0x15a41e8,44),0x1619240:read(0x1619240,16)}
    pages=sorted({a&~4095 for a in fragments})
    init=[]
    for a in pages:init.append(f'page(0x{a:x});')
    for i,(a,d) in enumerate(fragments.items()):
        init.append(f'unsigned char c{i}[]={{{",".join(map(str,d))}}};memcpy((void*)0x{a:x},c{i},sizeof(c{i}));')
    for a in pages:init.append(f'if(mprotect((void*)0x{a:x},4096,PROT_READ'+('|PROT_EXEC' if a>=0x6000000 else '')+'))return 3;')
    source=r'''
#define _GNU_SOURCE
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void page(uintptr_t a){void*p=mmap((void*)a,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);if(p==MAP_FAILED)exit(2);memset(p,0xcc,4096);}
int main(void){
'''+'\n'.join(init)+r'''
 unsigned char input[0x150],out[24];
 for(unsigned pass=0;pass<2;pass++){
  memset(input,pass?0xa5:0x5a,sizeof(input));memset(out,pass?0xa5:0x5a,sizeof(out));
  uint64_t tag=UINT64_C(0x8000000000000000);memcpy(input,&tag,8);
  ((void*(*)(void*,const void*))0x6bed530)(out,input);
  uint64_t chunk=((uint64_t(*)(const void*,uint64_t))0x6bdbd90)(input,pass?UINT64_MAX:0);
  if(fwrite(out,1,24,stdout)!=24 || fwrite(&chunk,8,1,stdout)!=1)return 4;
 }
 return 0;
}'''
    with tempfile.TemporaryDirectory(prefix='rngd-direct-network-') as d:
        p=Path(d);(p/'test.c').write_text(source)
        subprocess.run(['cc','-O2','-Wall','-Wextra','-Werror',str(p/'test.c'),'-o',str(p/'test')],check=True,timeout=30)
        result=subprocess.run(['qemu-x86_64','-cpu','max',str(p/'test')],capture_output=True,check=True,timeout=10).stdout
    assert len(result)==64
    for index,poison in enumerate([0x5a,0xa5]):
        record=result[index*32:(index+1)*32]
        assert record[0]==0 and record[1:8]==bytes([poison])*7
        assert struct.unpack('<QQQ',record[8:])==(1,1,1)
    u=Uc(UC_ARCH_X86,UC_MODE_64)
    for page in [0x1d51000,0x1d52000]:u.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
    for a,b in [(0x1d517eb,0x1d51818),(0x1d5190e,0x1d51955)]:u.mem_write(a,read(a,b-a))
    stack=0x20000000;u.mem_map(stack,8192,UC_PROT_READ|UC_PROT_WRITE)
    cases=[]
    for count in [1,2,4,8,16,32,64]:
        for channels in [1,2]:
            u.mem_write(stack,bytes([0xa5])*8192)
            for offset,value in [(0x280,count),(0x150,1),(0x260,1),(0x158,1)]:u.mem_write(stack+offset,struct.pack('<Q',value))
            u.mem_write(stack+0x13,bytes([channels-1]));u.mem_write(stack+0x16,b'\0')
            u.reg_write(UC_X86_REG_RSP,stack)
            u.emu_start(0x1d517eb,0x1d51818,count=30)
            assert u.reg_read(UC_X86_REG_RIP)==0x1d51818
            assert [u.reg_read(r) for r in [UC_X86_REG_RAX,UC_X86_REG_RCX,UC_X86_REG_RDX]]==[count.bit_length()-1,0,0]
            u.emu_start(0x1d5190e,0x1d51955,count=30)
            assert u.reg_read(UC_X86_REG_RIP)==0x1d51955
            data=bytes(u.mem_read(stack+0xa58,8))
            assert data==bytes([(channels-1)<<4,count.bit_length()-1,0,0,1,0,0,0])
            cases.append({'num_slices':count,'channels':channels,'network_bytes':data.hex()})
    return {'driver_sha256':DIGEST,'source_discriminant':'0x8000000000000000','name':'Direct',
            'topology':0,'dimensions':[1,1],'chunk':1,'leaf_cases_passed':2,'store_cases_passed':len(cases),
            'cases':cases,'compiler_pipeline_invoked':False,'native_inference_verified':False,
            'scope':'Isolated metadata leaves and scalar aggregate stores; no device execution.'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('driver',type=Path)
    print(json.dumps(verify(p.parse_args().driver),indent=2))
