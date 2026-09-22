#!/usr/bin/env python3
"""Check last-dimension bit fields and execute the no-special-dimension stores.

Requires pyelftools, Capstone and Unicorn. No vendor compiler or device access.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_RIP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX

DIGEST='32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
FIELDS=[('last_dim_pad_value',0,32,0x6c92d5a,0x6c92d6f),
        ('last_dim',32,3,0x6c92d91,0x6c92d9f),
        ('pad_order',35,1,0x6c92dc3,0x6c92dca),
        ('last_dim_rightmost_valid_count_dim',36,4,0x6c92deb,0x6c92df2),
        ('last_dim_left_pad_size',40,7,0x6c92e15,0x6c92e1c),
        ('type_conversion',48,4,0x6c92e56,0x6c92e5d),
        ('last_dim_left_pad_mode',54,1,0x6c92e7f,0x6c92e86),
        ('zero_point_dims',56,8,0x6c92ea6,0x6c92eb4)]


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
    assert reloc[0x71e52f8]==0x6c92ee0
    assert reloc[0x7242438]==0x6c92d20
    decoder=Cs(CS_ARCH_X86,CS_MODE_64);decoder.detail=True
    def ins(a):return next(decoder.disasm(read(a,15),a))
    for name,_,_,label,length in FIELDS:
        i=ins(label);assert i.mnemonic=='lea' and i.op_str.startswith('rsi, [rip')
        address=i.address+i.size+i.operands[1].mem.disp
        i=ins(length);assert i.mnemonic=='mov' and i.op_str.startswith('edx, ')
        assert read(address,i.operands[1].imm)==name.encode()
    for a,expected in [(0x6c92d47,'mov eax, dword ptr [rbx]'),
        (0x6c92d7a,'movzx ebp, byte ptr [rbx + 4]'),(0x6c92d80,'and dl, 7'),
        (0x6c92daf,'shr dl, 3'),(0x6c92db2,'and dl, 1'),(0x6c92dd8,'shr bpl, 4'),
        (0x6c92e00,'movzx edx, byte ptr [rbx + 5]'),(0x6c92e04,'and dl, 0x7f'),
        (0x6c92e2a,'movzx ebp, byte ptr [rbx + 6]'),(0x6c92e30,'and dl, 0xf'),
        (0x6c92e68,'shr bpl, 6'),(0x6c92e6c,'and bpl, 1'),
        (0x6c92e94,'movzx edx, byte ptr [rbx + 7]')]:
        i=ins(a);assert i.mnemonic+' '+i.op_str==expected
    uc=Uc(UC_ARCH_X86,UC_MODE_64)
    uc.mem_map(0x63ec000,4096,UC_PROT_READ|UC_PROT_EXEC)
    uc.mem_write(0x63ecd2e,read(0x63ecd2e,0x63ecd56-0x63ecd2e))
    out=0x30000000
    uc.mem_map(out,4096,UC_PROT_READ|UC_PROT_WRITE)
    def guard(_uc,_access,a,n,_value,_user):assert out<=a and a+n<=out+24
    uc.hook_add(UC_HOOK_MEM_WRITE,guard)
    for poison in (0xa5,0x5a):
        uc.mem_write(out,bytes([poison])*32)
        uc.reg_write(UC_X86_REG_R12,out)
        uc.emu_start(0x63ecd2e,0x63ecd51,count=16)
        assert uc.reg_read(UC_X86_REG_RIP)==0x63ecd51
        assert bytes(uc.mem_read(out,24))==struct.pack('<QQQ',0,1<<39,(1<<64)-1)
        assert bytes(uc.mem_read(out+24,8))==bytes([poison])*8
    names = ['None','Int4ToInt5','Int4ToInt32','Int8ToInt9','Int8ToInt32',
             'Int16ToInt32','Float8e4m3ToFloat32','Float8e5m2ToFloat32',
             'Bfloat16ToFloat32','Float16ToFloat32','Float32ToBfloat16',
             'Int4ToInt9','Int16ToInt9','Float8e4m3ToBfloat16','Float8e5m2ToBfloat16']
    assert reloc[0x71e4090] == 0x6c92fa0
    assert reloc[0x71e4050] == 0x6c932b0
    assert read(0x6c932c7+7-0x56e7e17,17) == b'InvalidBitPattern'
    assert read(0x6c932ce+7-0x56e7e0d,13) == b'invalid_bytes' 
    for a,expected in [(0x6c92e33,'cmp dl, 0xf'),
                       (0x6c92e36,'sete byte ptr [rsp + 0xa]')]:
        i=ins(a);assert i.mnemonic+' '+i.op_str == expected
    enum=Uc(UC_ARCH_X86,UC_MODE_64)
    enum.mem_map(0x6c92000,4096,UC_PROT_READ|UC_PROT_EXEC)
    enum.mem_write(0x6c92fa0,read(0x6c92fa0,0x22))
    enum.mem_map(0x15ab000,4096,UC_PROT_READ)
    enum.mem_write(0x15ab000,read(0x15ab000,4096))
    enum.mem_map(out,4096)
    for code,name in enumerate(names):
        enum.mem_write(out,bytes([code]))
        enum.reg_write(UC_X86_REG_RDI,out)
        enum.reg_write(UC_X86_REG_RSI,0)
        enum.emu_start(0x6c92fa0,0x6c92fbf,count=16)
        assert enum.reg_read(UC_X86_REG_RIP)==0x6c92fbf
        assert read(enum.reg_read(UC_X86_REG_RSI),enum.reg_read(UC_X86_REG_RDX)).decode()==name
    return {'driver_sha256':DIGEST,'formatter':'0x6c92d20',
            'conversion_names':names,'conversion_cases_passed':len(names),
            'fields':[{'name':n,'bit':b,'width':w} for n,b,w,_,_ in FIELDS],
            'no_special_dimension_word':'0x0000008000000000',
            'rightmost_valid_count':'0xffffffffffffffff','store_cases_passed':2,
            'compiler_pipeline_invoked':False,'native_inference_verified':False,
            'limitations':'No-special-dimension store branch executed in isolation; full constructor and hardware validity not tested.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('driver',type=Path)
    print(json.dumps(verify(parser.parse_args().driver),indent=2))
