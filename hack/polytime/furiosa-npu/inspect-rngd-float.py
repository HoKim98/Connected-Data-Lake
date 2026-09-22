#!/usr/bin/env python3
"""Check FP-cluster field anchors in the pinned ELF without executing it."""
import argparse,hashlib,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
DIGEST='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
p=argparse.ArgumentParser(description=__doc__);p.add_argument('elf',type=Path);a=p.parse_args()
assert hashlib.sha256(a.elf.read_bytes()).hexdigest()==DIGEST
with a.elf.open('rb') as f:
 e=ELFFile(f);sections=[(s['sh_addr'],s.data()) for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
 rels={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
def read(address,size):
 for base,data in sections:
  if base<=address and address+size<=base+len(data):return data[address-base:address-base+size]
 raise ValueError('unmapped ELF address')
fields=[('fp_destination',0x108,0x6ca4dad,0x15ac08e),('fp_fma',0x110,0x6ca4dbc,0x15ac09c),
 ('fp_fpu',0x130,0x6ca4dcb,0x15ac0a2),('fp_exp',0x148,0x6ca4dda,0x15ac0a8),
 ('fp_mul0',0x150,0x6ca4de9,0x15ac0ae),('fp_mul1',0x168,0x6ca4df8,0x15ac0b5)]
for name,offset,code,string in fields:
 assert read(string,len(name))==name.encode()
 assert read(code,7)==b'\x48\x8d\x87'+struct.pack('<I',offset)
assert rels[0x7241f18]==0x6c79fc0
assert read(0x15aac38,10)==bytes([0,1,2,4,5,6,7,8,9,10])
base=0x15aa508
mode_target=base+struct.unpack('<i',read(base+14*4,4))[0]
assert mode_target==0x6c8c682
assert read(0x1d306f9,5)==b'\xbf\x0e\x00\x00\x00'
print(json.dumps(dict(elf_sha256=DIGEST,method='static ELF bytes, relocations and bounded disassembly; no compiler execution',
 arithmetic_offset=0x230,fields=[dict(name=n,offset=o,pointer_instruction=hex(c),name_address=hex(s)) for n,o,c,s in fields],
 fp_route_formatter='0x6c79fc0',route_fields=dict(fma=0,fpu=4,exp=8,mul0=12,mul1=16,cluster_io=20),
 fpu_mode_tag=14,fpu_conversion_table=[0,1,2,4,5,6,7,8,9,10],
 native_modes=dict(add=[0x110,1],subtract=[0x110,2],multiply=[0x150,1],divide=[0x130,1],sqrt=[0x130,2],exp=[0x148,1],neg_exp=[0x148,2],tanh=[0x130,5],sigmoid=[0x130,6],erf=[0x130,7],log=[0x130,8],sin=[0x130,9],cos=[0x130,10])),indent=2))
