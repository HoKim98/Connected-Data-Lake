#!/usr/bin/env python3
"""Compare complete commit blocks with the original isolated constructor.

Only a leaf constructor runs under QEMU user mode. No vendor compiler
pipeline or NPU execution occurs. Conversion patching is checked separately
using the original scalar fragment in Unicorn.
"""
import argparse
import hashlib
import json
import random
import struct
import subprocess
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_READ, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_R15, UC_X86_REG_RCX, UC_X86_REG_R14, UC_X86_REG_RIP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX
DIGEST='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'


def verify(path,library):
    assert hashlib.sha256(path.read_bytes()).hexdigest()==DIGEST
    with path.open('rb') as f:
        e=ELFFile(f);sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
        rels={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    def read(a,n):
        for b,d in sections:
            if b<=a and a+n<=b+len(d):return d[a-b:a-b+n]
        raise ValueError(hex(a))
    assert rels[0x72422c8]==0x6c893d0
    # Generic CommitUnit +0x268 is the named conversion field. The aggregate
    # uses generic-op base +0x1650, so this is its conversion byte +0x18b8.
    assert read(0x6474a5a,7).hex()=='488d8b68020000'
    assert read(0x158bd82,10)==b'conversion'
    assert rels[0x71b8cf8]==0x647dc80
    names=[]
    for index in range(3):
        length=struct.unpack('<Q',read(0x158c9a8+8*index,8))[0]
        names.append(read(rels[0x71b9230+8*index],length).decode())
    assert names==['NoCommitConversion','CommitF32ToBf16','CommitF32ToBf16Relu']
    assert read(0x1d5213a,7).hex()=='498d87b8180000'
    assert read(0x1d51682,7).hex()=='498db750160000' 
    code=read(0x6c893d0,0xb2)
    records=[];expected=[];rng=random.Random(0x6c893d0)
    for in_size in [0,1,8,255]:
        for size in [0,1,8,255]:
            for base in [0,32,0x7fffffff,0xffffffff]:
                for poison in [0,0xa5]:
                    limits=[rng.choice([0,1,256,65535]) for _ in range(8)]
                    strides=[rng.choice([-2147483648,-32,0,32,2147483647]) for _ in range(8)]
                    records.append(struct.pack('<IBBBx8H8i',base,in_size,size,poison,*limits,*strides))
                    out=bytearray(96);struct.pack_into('<IBB',out,8,base,in_size,size)
                    struct.pack_into('<8H8i',out,16,*limits,*strides);out[64:]=b'\xff'*32
                    expected.append(out)
    payload=b''.join(records);wanted=b''.join(expected)
    typed=[]
    for block in expected:
        for conversion in range(3):
            patched=bytearray(block);patched[0]=conversion;typed.append(patched)
    typed_wanted=b''.join(typed)
    source=r'''
#define _GNU_SOURCE
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
int main(void){
 unsigned char code[]={CODE};
 void *p=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(p==MAP_FAILED)return 2;memset(p,0xcc,4096);memcpy(p,code,sizeof(code));
 if(mprotect(p,4096,PROT_READ|PROT_EXEC))return 3;
 unsigned char *g=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(g==MAP_FAILED||mprotect(g+4096,4096,PROT_READ|PROT_WRITE))return 4;
 unsigned char *out=g+8192-104,input[56];uint16_t limits[8];int32_t strides[8];
 while(fread(input,1,56,stdin)==56){
  uint32_t base;memcpy(&base,input,4);memcpy(limits,input+8,16);memcpy(strides,input+24,32);
  uint64_t args[7]={8,(uintptr_t)limits,8,8,(uintptr_t)strides,8,base};
  memset(g+4096,input[6],4096);
  ((void*(*)(void*,const void*,uint64_t,uint64_t))p)(out,args,input[4],input[5]);
  uint64_t tag;memcpy(&tag,out,8);if(tag)return 5;
  for(unsigned char *a=g+4096;a<out;a++)if(*a!=input[6])return 6;
  if(fwrite(out+8,1,96,stdout)!=96)return 7;
 }
 return ferror(stdin)?8:0;
}'''.replace('CODE',','.join(map(str,code)))
    rust='''use std::io::{Read,Write};
use polytime_machine_npu::arch::furiosa::rngd::{addressing::TensorAddressing,commit::{Configuration,Conversion}};
fn main(){let mut data=Vec::new();std::io::stdin().read_to_end(&mut data).unwrap();assert_eq!(data.len()%56,0);
for row in data.chunks_exact(56){let mut limits=[0;8];let mut strides=[0;8];
for i in 0..8 {limits[i]=u16::from_le_bytes(row[8+2*i..10+2*i].try_into().unwrap());strides[i]=i32::from_le_bytes(row[24+4*i..28+4*i].try_into().unwrap());}
for conversion in [Conversion::None,Conversion::F32ToBf16,Conversion::F32ToBf16Relu] {let block=Configuration{addressing:TensorAddressing{base:u32::from_le_bytes(row[..4].try_into().unwrap()),size:row[5],limits,strides},in_size:row[4],conversion}.encode();
std::io::stdout().write_all(&block).unwrap();}}}
'''
    with tempfile.TemporaryDirectory(prefix='rngd-commit-') as d:
        p=Path(d);(p/'oracle.c').write_text(source);(p/'check.rs').write_text(rust)
        subprocess.run(['cc','-O2','-Wall','-Wextra','-Werror','-Wno-misleading-indentation',str(p/'oracle.c'),'-o',str(p/'oracle')],check=True,timeout=30)
        subprocess.run(['rustc','--edition','2024',str(p/'check.rs'),'--extern',f'polytime_machine_npu={library.resolve()}','-o',str(p/'check')],check=True,timeout=30)
        for command,reference in [(['qemu-x86_64','-cpu','max',str(p/'oracle')],wanted),([str(p/'check')],typed_wanted)]:
            result=subprocess.run(command,input=payload,capture_output=True,check=True,timeout=30)
            assert result.stdout==reference,'commit block differs from constructor/verified conversion patch'
    u=Uc(UC_ARCH_X86,UC_MODE_64);u.mem_map(0x1d52000,4096,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_write(0x1d52175,read(0x1d52175,0x11));u.mem_map(0x20000000,4096,UC_PROT_READ)
    for conversion in range(256):
        u.mem_write(0x20000000,bytes([conversion]));u.reg_write(UC_X86_REG_R15,0x20000000)
        u.reg_write(UC_X86_REG_RCX,0xa5a5a5a5a5a5ffff)
        u.emu_start(0x1d52175,0x1d52186,count=10)
        assert u.reg_read(UC_X86_REG_RIP)==0x1d52186
        assert u.reg_read(UC_X86_REG_R14)==0xa5a5a5a5a5a50000|conversion
    # Execute the original enum formatter's lookup instructions, stopping
    # before its final call into the formatting runtime.
    for page in [0x647d000,0x158c000,0x71b9000]:
        u.mem_map(page,4096,UC_PROT_READ|(UC_PROT_EXEC if page==0x647d000 else 0))
    u.mem_write(0x647dc80,read(0x647dc80,0x22))
    u.mem_write(0x158c9a8,read(0x158c9a8,24))
    u.mem_write(0x71b9230,b''.join(struct.pack('<Q',rels[0x71b9230+8*i]) for i in range(3)))
    for conversion,name in enumerate(names):
        u.mem_write(0x20000000,bytes([conversion]));u.reg_write(UC_X86_REG_RDI,0x20000000)
        u.reg_write(UC_X86_REG_RSI,0x1234)
        u.emu_start(0x647dc80,0x647dca2,count=20)
        assert u.reg_read(UC_X86_REG_RIP)==0x647dca2
        assert read(u.reg_read(UC_X86_REG_RSI),u.reg_read(UC_X86_REG_RDX)).decode()==name
    return {'driver_sha256':DIGEST,'constructor':'0x6c893d0','complete_block_bytes':96,
            'constructor_cases_passed':len(records),'conversion_patch_cases_passed':256,
            'typed_conversion_block_cases_passed':len(typed),'conversion_names':names,
            'typed_output_sha256':hashlib.sha256(typed_wanted).hexdigest(),
            'original_and_rust_output_sha256':hashlib.sha256(wanted).hexdigest(),
            'compiler_pipeline_invoked':False,'native_inference_verified':False,
            'scope':'Constructor, conversion-byte patch and named selector lookup; rounding, special values and hardware execution excluded.'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('driver',type=Path);p.add_argument('--rust-library',type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.driver,a.rust_library),indent=2))
