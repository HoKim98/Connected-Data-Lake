#!/usr/bin/env python3
"""Execute pinned hardware access-width table selection; no compiler pipeline."""
import argparse, hashlib, json, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RAX, UC_X86_REG_RSP, UC_X86_REG_RIP
DIGEST='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
p=argparse.ArgumentParser(description=__doc__);p.add_argument('driver',type=Path)
path=p.parse_args().driver
assert hashlib.sha256(path.read_bytes()).hexdigest()==DIGEST
with path.open('rb') as f:
 e=ELFFile(f);sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
 reloc={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
def read(a,n):
 for base,data in sections:
  if base<=a and a+n<=base+len(data):return data[a-base:a-base+n]
 raise ValueError(hex(a))
assert reloc[0x7242580]==0x6cb9e90
u=Uc(UC_ARCH_X86,UC_MODE_64)
for page in [0x6cb9000,0x20000000]:u.mem_map(page,4096)
u.mem_write(0x6cb9e90,read(0x6cb9e90,0x35))
results=[]
for pointer in [0,0xdeadbeef]:
 for context,mode,expected in [(0,0,[8]),(0,1,[4]),(1,0,[1,2,4,8,16,32]),(1,1,[1,2,4,8,16,32])]:
  u.reg_write(UC_X86_REG_RDI,pointer)
  u.reg_write(UC_X86_REG_RSI,context);u.reg_write(UC_X86_REG_RDX,mode)
  u.reg_write(UC_X86_REG_RSP,0x20000800);u.mem_write(0x20000800,struct.pack('<Q',0x20000000))
  u.emu_start(0x6cb9e90,0x20000000,count=24)
  assert u.reg_read(UC_X86_REG_RIP)==0x20000000
  count=u.reg_read(UC_X86_REG_RDX);assert count==len(expected)
  values=list(struct.unpack('<'+'Q'*count,read(u.reg_read(UC_X86_REG_RAX),count*8)))
  assert values==expected
  results.append({'context_selector':context,'mode_selector':mode,'widths':values})
print(json.dumps({'driver_sha256':DIGEST,'selector':'0x6cb9e90','cases_passed':len(results),'cases':results,
 'compiler_pipeline_invoked':False,'native_inference_verified':False,
 'scope':'Original access-width table selector, not complete fetch lowering; mode names not assigned.'},indent=2))
