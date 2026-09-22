#!/usr/bin/env python3
import hashlib,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_RDI,UC_X86_REG_RSP,UC_X86_REG_R13,UC_X86_REG_R14,UC_X86_REG_RIP
import argparse, random
parser=argparse.ArgumentParser(description='Isolated packing for every variant of the pinned TUC instruction serializer; no compiler pipeline.');parser.add_argument('driver',type=Path);args=parser.parse_args();path=args.driver
assert hashlib.sha256(path.read_bytes()).hexdigest()=='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
with path.open('rb') as f:
 e=ELFFile(f);sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS'];rel={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
def read(a,n):
 for b,d in sections:
  if b<=a and a+n<=b+len(d):return d[a-b:a-b+n]
 raise ValueError(hex(a))
u=Uc(UC_ARCH_X86,UC_MODE_64)
for a,size in [(0x6c80000,0x2000),(0x15a9000,4096),(0x7242000,4096),(0x20000000,0x4000)]:u.mem_map(a,size)
u.mem_write(0x6c80211,read(0x6c80211,0x100b));u.mem_write(0x15a9a10,read(0x15a9a10,21*4))
u.mem_write(0x72425e8,struct.pack('<Q',0x20001000));u.mem_write(0x20001000,b'\x48\xb8'+struct.pack('<Q',0x20002000)+b'\xc3');u.mem_write(0x20002004,struct.pack('<I',64))
def guard(u,a,size,data):
 if not (0x6c80211<=a<=0x6c8121c or 0x20001000<=a<0x2000100b):raise RuntimeError(hex(a))
u.hook_add(UC_HOOK_CODE,guard)
def pack(v):
 u.reg_write(UC_X86_REG_RDI,v);u.reg_write(UC_X86_REG_RSP,0x20000800)
 u.emu_start(0x6c80211,0x6c8121c,count=1000)
 if u.reg_read(UC_X86_REG_RIP)!=0x6c8121c:raise RuntimeError('no return')
 width=u.reg_read(UC_X86_REG_R14);payload=u.reg_read(UC_X86_REG_R13)
 if width>25:raise RuntimeError('width '+str(width))
 return payload<<(25-width),width
out=[]
for tag in range(21):
 row=dict(tag=tag,opcode=int(read(rel[0x71e2ae8+tag*8],7),2),bits=[],rejected=[])
 try:base,width=pack(tag);row.update(base=base,width=width)
 except Exception as e:row['error']=str(e);out.append(row);continue
 for bit in range(8,64):
  try:value,w=pack(tag|(1<<bit));row['bits'].append([bit,value^base,w])
  except Exception as e:row['rejected'].append([bit,str(e)])
 out.append(row)
names=['Nop','ImmToSfr','SetSfrFromRegister','LoadSfrFromMemory','LoadSfr','Stall','ParallelMemSet','ParallelCopy','LoadTable','LoadRegisterFile','LoadVectorRegisterFile','ExecuteTensorUnit','Wait','Interrupt','Profile','ProfileImmediate','ProfileFlush','SetProfileId','SetProfileIdImmediate','Add','AddImmediate']
rng=random.Random(0x524e4744)
for row in out:
 row['name']=names[row['tag']]
 assert 'error' not in row and not row['rejected']
 row['examples']=[]
 for _ in range(64):
  operand=row['tag'];predicted=row['base']
  for bit,value,width in row['bits']:
   if rng.getrandbits(1):operand|=1<<bit;predicted^=value
  actual,width=pack(operand)
  assert actual==predicted
  row['examples'].append(dict(internal_operand=hex(operand),word=hex((row['opcode']<<25)|actual)))
print(json.dumps(dict(driver_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),method='Original isolated field-packing branches; allocation and output helpers excluded; hardware register count getter replaced by 64',compiler_pipeline_invoked=False,native_semantics_verified=False,cases_passed=21*(1+56+64),variants=out),indent=2))
