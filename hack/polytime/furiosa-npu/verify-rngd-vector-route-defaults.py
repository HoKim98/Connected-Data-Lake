#!/usr/bin/env python3
"""Execute complete route-builder paths with no optional VRU record.

QEMU executes original AVX instructions; only the hardware-parameter getter
is substituted. No compiler pipeline or native tensor operation is invoked.
"""
import argparse, hashlib, json, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
p=argparse.ArgumentParser(description=__doc__);p.add_argument('driver',type=Path)
path=p.parse_args().driver
sha=hashlib.sha256(path.read_bytes()).hexdigest()
assert sha=='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
with path.open('rb') as f:
 e=ELFFile(f);sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
 rels={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
def read(a,n):
 for b,d in sections:
  if b<=a and a+n<=b+len(d):return d[a-b:a-b+n]
 raise ValueError(hex(a))
# Original enum formatter indexes these length/relative-name tables.
assert rels[0x71e33f8]==0x6c87be0
name_base=0x6c87bf8-0x56dd858
length_base=0x6c87bed-0x56dd88d
names=[read(name_base+struct.unpack('<i',read(name_base+4*i,4))[0],
            struct.unpack('<Q',read(length_base+8*i,8))[0]).decode() for i in range(8)]
assert names==['Nop','Int4','Int8','Int16','Float8e4m3','Float8e5m2','Bfloat16','Float16']
assert read(0x6ca41f7,4).hex()=='4883c762'
assert read(0x15abe7a,20)==b'cast_compaction_mode'
fragments={0x1d4e420:read(0x1d4e420,0xb00),0x6c85d80:read(0x6c85d80,5),
 0x6c860d0:read(0x6c860d0,3),0x63d00b0:read(0x63d00b0,0x15),
 0x20001000:b'\x48\xb8'+struct.pack('<Q',0x20002000)+b'\xc3',
 0x20002048:struct.pack('<I',64),0x72425e8:struct.pack('<Q',0x20001000)}
for slot,target in [(0x7242210,0x6c85d80),(0x7242230,0x6c860d0),(0x723c420,0x63d00b0)]:
 assert rels[slot]==target;fragments[slot]=struct.pack('<Q',target)
pages=sorted({p for a,d in fragments.items() for p in range(a&~4095,(a+len(d)+4095)&~4095,4096)})
init=[f'page(0x{a:x});' for a in pages]
for i,(a,d) in enumerate(fragments.items()):
 init.append(f'unsigned char c{i}[]={{{",".join(map(str,d))}}};memcpy((void*)0x{a:x},c{i},sizeof(c{i}));')
init += [f'if(mprotect((void*)0x{a:x},4096,PROT_READ|PROT_EXEC))return 4;' for a in pages]
source=r'''
#define _GNU_SOURCE
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void page(uintptr_t a){if(mmap((void*)a,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0)==MAP_FAILED)exit(2);}
int main(void){
'''+ '\n'.join(init)+r'''
 unsigned char in[0x2000],out[128];
 for(unsigned tag=1;tag<=2;tag++)for(unsigned kind=0;kind<(tag==1?7:1);kind++)for(unsigned n=0;n<(tag==1?3:1);n++){
  memset(in,0,sizeof(in));memset(out,0xa5,sizeof(out));
  uint64_t absent=UINT64_MAX;memcpy(in+0x790,&absent,8);
  in[0x1b68]=tag;in[0x1b69]=kind;in[0x1b6a]=n==2?15:n;
  ((void*(*)(void*,void*,uint64_t,uint64_t))0x1d4e420)(out,in,0,0);
  if(fwrite(out,1,sizeof(out),stdout)!=sizeof(out))return 3;
 }
 return 0;
}'''
with tempfile.TemporaryDirectory(prefix='rngd-route-defaults-') as tmp:
 t=Path(tmp);(t/'test.c').write_text(source)
 subprocess.run(['cc','-O2','-Wall','-Wextra','-Werror',str(t/'test.c'),'-o',str(t/'test')],check=True,timeout=30)
 result=subprocess.run(['qemu-x86_64','-cpu','max',str(t/'test')],capture_output=True,check=True,timeout=10).stdout
cases=[]
for tag in [1,2]:
 for kind in (range(7) if tag==1 else [0]):
  for count in ([0,1,15] if tag==1 else [0]):
   row=result[len(cases)*128:(len(cases)+1)*128]
   expected=bytearray(112);expected[8]=1 if tag==1 else 0;expected[12]=63
   if tag==1:struct.pack_into('<H',expected,0x6a,(kind+1)|(count<<4))
   assert row==expected+b'\xa5'*16,(tag,kind,count,row.hex(),expected.hex())
   cases.append({'tag':tag,'kind':kind,'count':count,'route_hex':row[8:112].hex()})
assert len(result)==len(cases)*128
print(json.dumps({'driver_sha256':sha,'entry':'0x1d4e420','cases_passed':len(cases),
 'cases':cases,'cast_target_names':names,'hardware_parameter_getter_substituted':True,'native_inference_verified':False,
 'scope':'Absent optional VRU record; tags 1 and 2 only. Tag names and complete tensor pipeline are not established.'},indent=2))
