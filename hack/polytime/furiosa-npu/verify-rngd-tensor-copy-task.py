#!/usr/bin/env python3
"""Check native fetch/commit task submission; DMA/TU data are not emulated."""
import argparse,json,struct,hashlib
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_SP,UC_ARM64_REG_PC,UC_ARM64_REG_X0
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--task',type=Path,required=True)
task=p.parse_args().task.read_bytes()
assert len(task) in (1792,2816)
full=len(task)==2816
config_size=1320 if full else 352
source_stack=0x300000-(1328 if full else 352)
cases=[]
for tail, outcome in [(t,o) for t in [0,1,62,63] for o in ['complete','busy','timeout']]:
 u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
 for a,n in [(0x200000,4096),(0x2ff000,4096),(0xc000000,4096),(0x11000,4096)]:u.mem_map(a,n)
 u.mem_write(0x200000,task);u.reg_write(UC_ARM64_REG_SP,0x300000)
 u.mem_write(0xc000020,struct.pack('<QQ',(tail+1)%64 if outcome=='busy' else tail,tail))
 publications=[]
 def write(u,access,a,size,value,data):
  assert 0x2ff000<=a<0x300000 or 0xc000000<=a<0xc001000
  if a==0xc000028:
   publications.append(value)
   if outcome=='complete':u.mem_write(0xc000020,struct.pack('<Q',value))
 u.hook_add(UC_HOOK_MEM_WRITE,write)
 u.emu_start(0x200000,0x110c0,count=6000000)
 assert u.reg_read(UC_ARM64_REG_PC)==0x110c0
 assert u.reg_read(UC_ARM64_REG_X0)=={'complete':0,'busy':1,'timeout':2}[outcome]
 assert u.reg_read(UC_ARM64_REG_SP)==0x300000
 if outcome=='busy':
  assert publications==[]
  cases.append({'initial_tail':tail,'outcome':outcome});continue
 assert publications==[(tail+9)%64]
 argument=struct.unpack('<Q',u.mem_read(0xc000240,8))[0]
 assert argument==(0xff1000<<32)|((config_size//8)<<24)|source_stack
 assert bytes(u.mem_read(source_stack,config_size))==task[1024:1024+config_size]
 expected=[0x2c61a71e,0x22010000,0x2c002106,0x22010000,0x08400000,0x2000002b if full else 0x20000023,0x22000000,0x2c20a30e,0x22010000]
 for i,word in enumerate(expected):
  assert struct.unpack('<I',u.mem_read(0xc000100+((tail+i)%64)*4,4))[0]==word
 for register,src,dst in [(12,0xc010400000,0x10001000),(0,0xc010300000,0x10000000),(4,0x10001000,0xc010400000)]:
  descriptor=struct.unpack('<Q',u.mem_read(0xc000200+register*8,8))[0]
  assert descriptor%256==0
  assert struct.unpack('<QQ',u.mem_read(descriptor+16,16))==(src,dst)
  for off in [48,96]:assert struct.unpack('<i',u.mem_read(descriptor+off,4))[0]==32
 cases.append({'initial_tail':tail,'outcome':outcome,'published_tails':publications})
print(json.dumps({'task_sha256':hashlib.sha256(task).hexdigest(),'scope':'Queue, descriptors, SFR source and statuses only; no tensor computation is emulated.','cases_passed':len(cases),'cases':cases,'native_inference_verified':False},indent=2))
