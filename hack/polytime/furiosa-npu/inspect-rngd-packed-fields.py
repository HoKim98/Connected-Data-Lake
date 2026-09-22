#!/usr/bin/env python3
"""Recover packed argument fields from isolated Debug formatters, not a compiler pipeline."""
import argparse,hashlib,json,struct,random
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64,UC_HOOK_CODE
from unicorn.x86_const import *
parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('driver',type=Path);parser.add_argument('layouts',type=Path);args=parser.parse_args();path=args.driver
sha=hashlib.sha256(path.read_bytes()).hexdigest()
assert sha=='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
with path.open('rb') as f:
 e=ELFFile(f);sections=[(s.name,s['sh_addr'],s.data(),s['sh_flags']) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS'];rel={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
u=Uc(UC_ARCH_X86,UC_MODE_64);u.ctl_set_tcg_buffer_size(8*1024*1024);pages=set()
def mapping(a,n):
 for page in range(a&~4095,(a+n+4095)&~4095,4096):
  if page not in pages:u.mem_map(page,4096);pages.add(page)
for name,a,b,flags in sections:
 if flags&2 and not flags&4 and a and name not in ['.eh_frame','.eh_frame_hdr']:
  mapping(a,len(b));u.mem_write(a,b)
 if name=='.text':
  a0=0x6c70000;n=0x50000;mapping(a0,n);u.mem_write(a0,b[a0-a:a0-a+n])
for a in [0x30000000,0x31000000,0x32000000]:mapping(a,0x20000)
slots=[0x7245ad0,0x72462a0,0x7246028,0x7245ad8,0x7245818]
for i,slot in enumerate(slots):u.mem_write(slot,struct.pack('<Q',0x30000000+i*16));u.mem_write(0x30000000+i*16,b'\xc3')
fields=[];classname='';start=end=0
def hook(u,a,size,data):
 global classname
 if 0x30000000<=a<0x30000100:
  kind=(a-0x30000000)//16;rdi=u.reg_read(UC_X86_REG_RDI)
  if kind==0:
   classname=bytes(u.mem_read(u.reg_read(UC_X86_REG_RDX),u.reg_read(UC_X86_REG_RCX))).decode();u.reg_write(UC_X86_REG_RAX,rdi)
  elif kind==1:
   name=bytes(u.mem_read(u.reg_read(UC_X86_REG_RSI),u.reg_read(UC_X86_REG_RDX))).decode()
   pointer=u.reg_read(UC_X86_REG_RCX);vtable=u.reg_read(UC_X86_REG_R8)
   n=struct.unpack('<Q',u.mem_read(vtable+8,8))[0]
   if n>64:raise RuntimeError('large field '+name)
   fields.append(dict(name=name,value=bytes(u.mem_read(pointer,n)).hex(),size=n,vtable=hex(vtable)))
   u.reg_write(UC_X86_REG_RAX,rdi)
  else:u.reg_write(UC_X86_REG_RAX,0)
 elif not start<=a<end:
  raise RuntimeError('escaped '+hex(a))
u.hook_add(UC_HOOK_CODE,hook)
layouts=json.loads(args.layouts.read_text());result=[]
for layout in layouts:
 names=[x['name'] for x in layout['fields']]
 if not names or not any(n.startswith(('Parallel','LoadRegister','LoadVector','LoadTable','LoadSfr','ReduceLayerMode','DotProductEngineAccInfo','FxpFpConvert','VectorUnitOpMode','MainFetchLastDim','MainFetchMode','CastCompaction','RegisterFile')) for n in names):continue
 start=int(layout['start'],16);end=int(layout['end'],16);row=dict(formatter=layout['start'],fields=[],bit_effects=[])
 indirect=start in (0x6c794b0,0x6c87b30,0x6ca4550)
 row['argument_is_reference_wrapper']=indirect
 def evaluate(word):
  fields.clear();u.mem_write(0x32000000,word.to_bytes(8,'little')+bytes(2040));u.mem_write(0x32000800,struct.pack('<Q',0x32000000));u.mem_write(0x31000800,struct.pack('<Q',0x30001000));u.reg_write(UC_X86_REG_RSP,0x31000800);u.reg_write(UC_X86_REG_RDI,0x32000800 if indirect else 0x32000000);u.reg_write(UC_X86_REG_RSI,0x32010000)
  u.emu_start(start,0x30001000,count=10000)
  if u.reg_read(UC_X86_REG_RIP)!=0x30001000:raise RuntimeError('no exit')
  return [dict(f) for f in fields]
 try:
  for bit in [-1]+list(range(64)):
   observed=evaluate(0 if bit==-1 else 1<<bit)
   if bit==-1:row['name']=classname;row['fields']=observed
   else:
    changes=[dict(name=b['name'],before=a['value'],after=b['value']) for a,b in zip(row['fields'],observed) if a!=b]
    if changes:row['bit_effects'].append(dict(bit=bit,changes=changes))
  rng=random.Random(start);row['mixed_examples']=[]
  for _ in range(64):
   word=rng.getrandbits(64);observed=evaluate(word)
   predicted={f['name']:int.from_bytes(bytes.fromhex(f['value']),'little') for f in row['fields']}
   for effect in row['bit_effects']:
    if word&(1<<effect['bit']):
     for change in effect['changes']:
      predicted[change['name']]^=int.from_bytes(bytes.fromhex(change['before']),'little')^int.from_bytes(bytes.fromhex(change['after']),'little')
   actual={f['name']:int.from_bytes(bytes.fromhex(f['value']),'little') for f in observed}
   assert predicted==actual, ('nonlinear field',word,predicted,actual)
   row['mixed_examples'].append(dict(word=word,decoded=actual))
 except Exception as error:row['error']=str(error)
 result.append(row)
print(json.dumps(dict(driver_sha256=sha,compiler_pipeline_invoked=False,native_semantics_verified=False,method='Isolated Debug field extraction; external formatting routines intercepted; reference wrappers unwrapped at three pinned formatter addresses; 64 one-hot plus 64 mixed-bit checks per layout',layouts=result),indent=2))
