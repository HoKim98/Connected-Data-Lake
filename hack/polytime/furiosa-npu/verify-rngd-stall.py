#!/usr/bin/env python3
"""Check the pinned Stall opcode/name and execute its register-field encoder."""
import argparse,hashlib,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RDX,UC_X86_REG_RSP,UC_X86_REG_RIP,UC_X86_REG_R13,UC_X86_REG_R14
p=argparse.ArgumentParser(description=__doc__);p.add_argument('driver',type=Path);path=p.parse_args().driver
sha=hashlib.sha256(path.read_bytes()).hexdigest();assert sha=='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
with path.open('rb') as f:
 e=ELFFile(f);sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
 rel={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
def read(a,n):
 for b,d in sections:
  if b<=a and a+n<=b+len(d):return d[a-b:a-b+n]
 raise ValueError(hex(a))
assert 0x134ef4c+struct.unpack('<i',read(0x134ef4c+5*4,4))[0]==0x196fd8e
assert read(0x196fda0,7)==bytes.fromhex('488d357e129eff')
assert read(0x196fda7-0x61ed82,5)==b'Stall'
assert read(0x196fdb3,5)==bytes.fromhex('ba05000000')
assert rel[0x71e2ae8+5*8]==0x15a9b41 and read(0x15a9b41,7)==b'0000111'
assert 0x15a9a10+struct.unpack('<i',read(0x15a9a10+5*4,4))[0]==0x6c81115
u=Uc(UC_ARCH_X86,UC_MODE_64)
for a in [0x6c81000,0x7242000,0x20000000]:u.mem_map(a,4096)
u.mem_write(0x6c81115,read(0x6c81115,0xb4))
u.mem_write(0x72425e8,struct.pack('<Q',0x20000100))
u.mem_write(0x20000100,b'\x48\xb8'+struct.pack('<Q',0x20000200)+b'\xc3')
u.mem_write(0x20000204,struct.pack('<I',64))
for register in range(64):
 u.reg_write(UC_X86_REG_RDX,register);u.reg_write(UC_X86_REG_RSP,0x20000800)
 u.emu_start(0x6c81115,0x6c8121c,count=100)
 assert u.reg_read(UC_X86_REG_RIP)==0x6c8121c
 assert u.reg_read(UC_X86_REG_R13)==register and u.reg_read(UC_X86_REG_R14)==6
print(json.dumps({'driver_sha256':sha,'name':'Stall','opcode':7,'field_cases_passed':64,
 'field_bits':6,'parameter_getter_substituted':True,'native_inference_verified':False,
 'scope':'Name/opcode and isolated register-field encoding; allocation/output helpers excluded.'},indent=2))
