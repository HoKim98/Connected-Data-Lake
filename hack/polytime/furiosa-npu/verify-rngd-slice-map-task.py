#!/usr/bin/env python3
"""Validate the directly emitted read-only slice-ID map probe with Unicorn.

Synthetic SFR reads check classification and access bounds, not NPU inference.
"""
import json, argparse
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_EXEC
from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_PC
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--task',required=True,type=Path)
code=parser.parse_args().task.read_bytes()
assert len(code)==136
cases=[]
for spare in range(65):
 values=list(range(64));values.insert(spare,64);cases.append((values,0))
cases += [(list(range(64))[::-1]+[64],0),([0]*65,1),([64]*65,3),([255]+list(range(64)),2)]
for values,expected in cases:
 u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(0x200000,4096,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(0x200000,code);u.mem_map(0x11000,4096,UC_PROT_READ|UC_PROT_EXEC)
 addresses={0xe000000+i*0x10000 for i in range(65)}
 for i,value in enumerate(values):
  a=0xe000000+i*0x10000;u.mem_map(a,4096,UC_PROT_READ);u.mem_write(a,bytes([value]))
 reads=[]
 def read(u,access,a,size,value,data):
  assert a in addresses and size==1;reads.append(a)
 def write(*args):raise AssertionError('unexpected write')
 u.hook_add(UC_HOOK_MEM_READ,read);u.hook_add(UC_HOOK_MEM_WRITE,write)
 u.emu_start(0x200000,0x110c0,count=1000)
 assert u.reg_read(UC_ARM64_REG_PC)==0x110c0
 assert u.reg_read(UC_ARM64_REG_X0)==expected
 if expected==0:assert len(reads)==65
print(json.dumps({'cases_passed':len(cases),'register_writes':0,'compiler_pipeline_invoked':False,'native_inference_verified':False}))
