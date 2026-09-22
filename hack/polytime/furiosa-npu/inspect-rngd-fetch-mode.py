#!/usr/bin/env python3
"""Inspect fetch mode/indirect-table bit fields and fetch-mode enum labels.

Requires pyelftools, Capstone. No vendor compiler or device access.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

DIGEST='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
FIELDS=[('fetch_mode', 0, 2, 113849149, 113849170), ('num_zero_points', 4, 2, 113849204, 113849218), ('zero_point0', 8, 8, 113849251, 113849258), ('zero_point1', 16, 8, 113849291, 113849298), ('indirect_pointers_table_entry_size', 24, 3, 113849336, 113849343), ('tables', 28, 4, 113849376, 113849383), ('indirect_pointer_table_base', 32, 22, 113849442, 113849456), ('indirect_access_dim', 56, 3, 113849491, 113849498), ('table_base_mode', 59, 1, 113849534, 113849541), ('indirect_table_pointer_size', 60, 2, 113849577, 113849584), ('zero_point_tail_mode', 63, 1, 113849617, 113849631)]


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest()!=DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as f:
        elf=ELFFile(f)
        sections=[(s['sh_addr'],s.data()) for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS']
        reloc={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    def read(a,n):
        for base,data in sections:
            if base<=a and a+n<=base+len(data):return data[a-base:a-base+n]
        raise ValueError(hex(a))
    assert reloc[0x71e52d8]==0x6c92f90
    assert reloc[0x7242440]==0x6c93300
    decoder=Cs(CS_ARCH_X86,CS_MODE_64);decoder.detail=True
    def ins(a):return next(decoder.disasm(read(a,15),a))
    for name,_,_,label,length in FIELDS:
        i=ins(label);assert i.mnemonic=='lea' and i.op_str.startswith('rsi, [rip')
        address=i.address+i.size+i.operands[1].mem.disp
        i=ins(length);assert i.mnemonic=='mov' and i.op_str.startswith('edx, ')
        assert read(address,i.operands[1].imm)==name.encode()
    for a,expected in [(113849127, 'movzx ebp, byte ptr [r14]'), (113849133, 'and al, 3'), (113849181, 'shr bpl, 4'), (113849185, 'and bpl, 3'), (113849232, 'movzx edx, byte ptr [r14 + 1]'), (113849272, 'movzx edx, byte ptr [r14 + 2]'), (113849312, 'movzx ebp, byte ptr [r14 + 3]'), (113849319, 'and dl, 7'), (113849357, 'shr bpl, 4'), (113849397, 'movzx ecx, byte ptr [r14 + 6]'), (113849402, 'and ecx, 0x3f'), (113849405, 'movzx edx, byte ptr [r14 + 5]'), (113849410, 'movzx esi, byte ptr [r14 + 4]'), (113849415, 'shl ecx, 0x10'), (113849418, 'shl edx, 8'), (113849421, 'or edx, ecx'), (113849423, 'or edx, esi'), (113849467, 'movzx ebp, byte ptr [r14 + 7]'), (113849474, 'and dl, 7'), (113849514, 'shr dl, 3'), (113849517, 'and dl, 1'), (113849557, 'shr dl, 4'), (113849560, 'and dl, 3'), (113849598, 'shr bpl, 7')]:
        i=ins(a);assert i.mnemonic+' '+i.op_str==expected
    # Resolve both RIP-relative tables rather than infer enum order from strings.
    i=ins(0x6c93546);lengths=i.address+i.size+i.operands[1].mem.disp
    i=ins(0x6c93551);pointers=i.address+i.size+i.operands[1].mem.disp
    modes=['TensorLoop','IndirectLoop','TableLookUp','TensorLoopWithZeropoints']
    for tag,name in enumerate(modes):
        size=struct.unpack('<Q',read(lengths+tag*8,8))[0]
        address=pointers+struct.unpack('<i',read(pointers+tag*4,4))[0]
        assert read(address,size)==name.encode()
    return {'driver_sha256':DIGEST,'formatter':'0x6c93300',
            'fields':[{'name':n,'bit':b,'width':w} for n,b,w,_,_ in FIELDS],
            'fetch_modes':dict(enumerate(modes)),
            'compiler_pipeline_invoked':False,'native_inference_verified':False,
            'limitations':'Static field layout and enum labels only; no universal default or valid operation inferred.'}



if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('driver',type=Path)
    print(json.dumps(verify(parser.parse_args().driver),indent=2))
