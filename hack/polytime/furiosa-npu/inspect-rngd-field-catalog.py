#!/usr/bin/env python3
"""Enumerate field formatter references in the pinned RNGD configuration implementation."""
import argparse,hashlib,json,struct,bisect,re
from elftools.dwarf.callframe import FDE
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('driver',type=Path);args=parser.parse_args();path=args.driver
assert hashlib.sha256(path.read_bytes()).hexdigest()=='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
with path.open('rb') as f:
 e=ELFFile(f); ranges=sorted([[r['initial_location'],r['initial_location']+r['address_range']] for r in e.get_dwarf_info().EH_CFI_entries() if isinstance(r,FDE)]); sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
def read(a,n):
 for base,d in sections:
  if base<=a and a+n<=base+len(d):return d[a-base:a-base+n]
 return b''
starts=[a for a,b in ranges]
cs=Cs(CS_ARCH_X86,CS_MODE_64);instructions=list(cs.disasm(read(0x6c70000,0x50000),0x6c70000));out={}
for i,ins in enumerate(instructions):
 if ins.mnemonic!='lea' or not ins.op_str.startswith(('rsi, [rip ','rdx, [rip ')):continue
 target=ins.address+ins.size+int(ins.op_str.split('rip ')[1].split(']')[0].replace(' ',''),0)
 name_reg='edx' if ins.op_str.startswith('rsi') else 'ecx';length=None
 for after in instructions[i+1:i+12]:
  if after.mnemonic=='mov' and after.op_str.startswith(name_reg+', '):
   try:length=int(after.op_str.split(', ')[1],0)
   except ValueError:pass
   break
  if after.mnemonic in ['call','ret','jmp']:break
 if length is None or not 1<=length<=80:continue
 name=read(target,length)
 if not re.fullmatch(rb'[A-Za-z][A-Za-z0-9_: .-]*',name):continue
 n=bisect.bisect_right(starts,ins.address)-1
 if n<0:continue
 a,b=ranges[n]
 row=out.setdefault(hex(a),dict(start=hex(a),end=hex(b),fields=[],pointer_offsets=[]))
 row['fields'].append(dict(name=name.decode(),reference=hex(ins.address),string=hex(target)))
for row in out.values():
 a=int(row['start'],16);b=int(row['end'],16)
 for ins in cs.disasm(read(a,min(b-a,6000)),a):
  if ins.mnemonic=='lea' and re.search(r'\[(rdi|rbx) \+ 0x[0-9a-f]+\]',ins.op_str):row['pointer_offsets'].append(dict(instruction=hex(ins.address),value=ins.op_str))
print(json.dumps(list(out.values()),indent=2))
