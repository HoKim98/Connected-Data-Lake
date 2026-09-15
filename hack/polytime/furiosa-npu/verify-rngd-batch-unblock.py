#!/usr/bin/env python3
"""Verify pinned AArch64 batch readiness logic with synthetic producer values.

Requires pyelftools and Unicorn. Applies only two verified local relocations;
never links a vendor runtime into the crate or executes NPU inference.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm64_const import UC_ARM64_REG_X30, UC_ARM64_REG_PC
DIGEST='f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b'
RETURN,MMIO,PRODUCERS=0x30000000,0xc000000,0x40000000


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest()!=DIGEST:
        raise ValueError('unidentified object')
    with path.open('rb') as f:
        elf=ELFFile(f)
        code=bytearray(elf.get_section_by_name('.text').data()[:0x1d4])
        rodata=elf.get_section_by_name('.rodata').data()
        reloc=elf.get_section_by_name('.rela.text')
        symbols=elf.get_section(reloc['sh_link'])
        found=[]
        for r in reloc.iter_relocations():
            if r['r_offset']<0x1d4:
                symbol=symbols.get_symbol(r['r_info_sym'])
                assert elf.get_section(symbol['st_shndx']).name=='.rodata'
                assert r['r_addend']==0 and symbol['st_value']==0
                found.append((r['r_offset'],r['r_info_type']))
        assert found==[(0x1c,275),(0x24,277)]
        # ADRP x6, page 0x2000; ADD x6,x6,#0. Code is mapped at VA zero.
        assert struct.unpack_from('<I',code,0x1c)[0]==0x90000006
        assert struct.unpack_from('<I',code,0x24)[0]==0x910000c6
        struct.pack_into('<I',code,0x1c,0xd0000006)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    uc.mem_map(0,4096,UC_PROT_READ|UC_PROT_EXEC)
    uc.mem_write(0,struct.pack('<I',0xd4200000)*1024)
    uc.mem_write(0,bytes(code))
    uc.mem_map(0x2000,4096,UC_PROT_READ)
    uc.mem_write(0x2000,rodata)
    uc.mem_map(RETURN,4096,UC_PROT_READ|UC_PROT_EXEC)
    uc.mem_map(PRODUCERS,4096,UC_PROT_READ)
    for a in [0xfc000,0xff000,MMIO]:uc.mem_map(a,4096,UC_PROT_READ|UC_PROT_WRITE)
    writes=[]
    def guard(_uc,a,_size,_user):
        if not 0<=a<0x1d4:raise RuntimeError(f'escaped to {a:#x}')
    def write_guard(_uc,_access,a,n,v,_user):
        if a not in [0xffe98,0xffea0,MMIO+0x28]:raise RuntimeError(f'unexpected write {a:#x}')
        writes.append((a,n,v))
    uc.hook_add(UC_HOOK_CODE,guard)
    uc.hook_add(UC_HOOK_MEM_WRITE,write_guard)
    def put(a,v):uc.mem_write(a,struct.pack('<Q',v))
    rows=[]
    for blocker in [3,4,5]:
        for ready in [False,True]:
            for head in [0,31,32]:
                for wait_head in [0,127]:
                    uc.mem_write(0xff000,bytes(4096))
                    uc.mem_write(0xffea0,struct.pack('<II',head,head+1))
                    uc.mem_write(0xffe98,struct.pack('<I',wait_head))
                    uc.mem_write(0xffd98+8*(head&31),struct.pack('<IB3x',65,blocker))
                    value=10 if ready else 9
                    put(0xfc808,value)
                    put(PRODUCERS,value)
                    put(PRODUCERS+8,10)
                    operands={3:[10],4:[PRODUCERS,10],5:[PRODUCERS,0,PRODUCERS+8,10]}[blocker]
                    for i,v in enumerate(operands):put(0xff998+8*((wait_head+i)&127),v)
                    uc.reg_write(UC_ARM64_REG_X30,RETURN)
                    writes.clear()
                    uc.emu_start(0,RETURN,timeout=100000,count=256)
                    assert uc.reg_read(UC_ARM64_REG_PC)==RETURN
                    expected=[(0xffe98,4,wait_head+len(operands)),(MMIO+0x28,8,1),(0xffea0,4,head+1)] if ready else []
                    assert writes==expected,(blocker,ready,writes,expected)
                    rows.append({'blocker':blocker,'ready':ready,'batch_head':head,'wait_head':wait_head,'writes':list(writes)})
    return {'object_sha256':DIGEST,'cases_passed':len(rows),'cases':rows,
            'relocated_rodata_address':'0x2000','producer_values_synthetic':True,
            'compiler_pipeline_invoked':False,'native_inference_verified':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tuc_object',type=Path)
    print(json.dumps(verify(parser.parse_args().tuc_object),indent=2))
