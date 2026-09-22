#!/usr/bin/env python3
"""Execute the pinned spatial-address linearizer with explicit hardware parameters.

Only the global parameter getter is substituted. This is not an SFR-base
relocation or physical SRAM-address test.
"""
import argparse, hashlib, json, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_RAX
p=argparse.ArgumentParser(description=__doc__);p.add_argument('driver',type=Path)
path=p.parse_args().driver
sha=hashlib.sha256(path.read_bytes()).hexdigest()
assert sha=='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
with path.open('rb') as f:
 e=ELFFile(f);sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
def read(a,n):
 for b,d in sections:
  if b<=a and a+n<=b+len(d):return d[a-b:a-b+n]
 raise ValueError(hex(a))
u=Uc(UC_ARCH_X86,UC_MODE_64)
for page in [0x6c9f000,0x7242000,0x20000000]:u.mem_map(page,4096)
u.mem_write(0x6c9f690,read(0x6c9f690,0x167))
u.mem_write(0x72425e8,struct.pack('<Q',0x20000100))
u.mem_write(0x20000100,b'\x48\xb8'+struct.pack('<Q',0x20000200)+b'\xc3')
cases=[]
for clusters in [1,2]:
 for off,value in [(0x48,64),(0x8c,2),(0xd0,64),(0xd4,clusters)]:
  u.mem_write(0x20000200+off,struct.pack('<I',value))
 unit=0x400000
 span3=(64*clusters//2)*unit
 span2=(64//(64*clusters//2))*span3
 span1=(64//64)*span2
 span0=clusters*span1
 for local in [0,8,4096,0x7ffff]:
  for coord in [(0,0,0,0,0,local),(0,0,0,0,1,local),(1,1,1,1,1,local)]:
   u.mem_write(0x20000400,struct.pack('<6q',*coord))
   u.mem_write(0x20000800,struct.pack('<Q',0x20000000))
   u.reg_write(UC_X86_REG_RSP,0x20000800)
   u.reg_write(UC_X86_REG_RDI,0x20000400);u.reg_write(UC_X86_REG_RSI,unit)
   u.emu_start(0x6c9f690,0x20000000,count=256)
   assert u.reg_read(UC_X86_REG_RIP)==0x20000000
   expected=sum(a*b for a,b in zip(coord,[span0,span1,span2,span3,unit,1]))
   assert u.reg_read(UC_X86_REG_RAX)==expected
   cases.append({'clusters':clusters,'coordinates':coord,'linear':expected})
print(json.dumps({'driver_sha256':sha,'entry':'0x6c9f690','cases_passed':len(cases),
 'cases':cases,'parameter_getter_substituted':True,'native_inference_verified':False,
 'scope':'Arithmetic linearization only; coordinate bounds and physical/SFR relocation excluded.'},indent=2))
