#!/usr/bin/env python3
"""Check isolated execution-field packing and opcode insertion in Unicorn.

Requires pyelftools and Unicorn 2.1.4. No compiler pipeline, allocation helper,
model compilation or NPU execution is invoked. Only the identified fragments
and original read-only dispatch/opcode tables are mapped.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSP, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_RBX, UC_X86_REG_RIP

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
STACK = 0x20000000


def verify(path, tag=11):
    if tag not in (11, 12):
        raise ValueError("expected ExecuteTensorUnit or Wait tag")
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as f:
        elf = ELFFile(f)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']
        reloc = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
    def read(a, n):
        for base, data in sections:
            if base <= a and a+n <= base+len(data):
                return data[a-base:a-base+n]
        raise ValueError(f'unmapped original range {a:#x}')
    table = 0x15a9a10
    target = table + struct.unpack('<i', read(table + tag*4, 4))[0]
    assert target == 0x6c8028e
    slot = 0x71e2ae8 + tag*8
    opcode = reloc[slot]
    assert opcode == {11: 0x15a9b6b, 12: 0x15a9b72}[tag]
    assert read(opcode, 7) == {11: b'0010000', 12: b'0010001'}[tag]
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    ranges = [(0x6c80211, 0x6c80283), (0x6c8028e, 0x6c802bd), (0x6c8126b, 0x6c813a6)]
    for page in (0x6c80000, 0x6c81000):
        uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(page, b'\xcc'*4096)
    for start, end in ranges:
        uc.mem_write(start, read(start, end-start))
    uc.mem_map(0x15a9000, 4096, UC_PROT_READ)
    uc.mem_write(table, read(table, 13*4))
    uc.mem_write(opcode, read(opcode, 7))
    uc.mem_map(slot & ~4095, 4096, UC_PROT_READ)
    uc.mem_write(slot, struct.pack('<Q', opcode))
    uc.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    def guard(_uc, address, _size, _user):
        if not any(a <= address < b for a,b in ranges):
            raise AssertionError(f'escaped fragment {address:#x}')
    def write_guard(_uc, _access, address, size, _value, _user):
        if not (STACK <= address and address + size <= STACK + 4096):
            raise AssertionError(f'unexpected write {address:#x}')
    uc.hook_add(UC_HOOK_CODE, guard)
    uc.hook_add(UC_HOOK_MEM_WRITE, write_guard)
    cases = []
    for context in (0, 1):
        for main in (0, 1, 0x3c, 255):
            for bitmap in (0, 1, 0x8000, 0xa55a, 0xffff):
                value = tag | (context << 8) | (main << 16) | (bitmap << 32)
                uc.reg_write(UC_X86_REG_RSP, STACK+2048)
                uc.reg_write(UC_X86_REG_RDI, value)
                uc.emu_start(0x6c80211, 0x6c8121c, count=128)
                assert uc.reg_read(UC_X86_REG_RIP) == 0x6c8121c
                payload = (context << 24) | (main << 16) | bitmap
                assert uc.reg_read(UC_X86_REG_R13) == payload
                assert uc.reg_read(UC_X86_REG_R14) == 25
                # The skipped allocation fragment writes payload << 7 to a
                # temporary u32. Feed that value to the original opcode loop.
                uc.reg_write(UC_X86_REG_RBX, payload << 7)
                uc.emu_start(0x6c8126b, 0x6c813a6, count=256)
                assert uc.reg_read(UC_X86_REG_RIP) == 0x6c813a6
                word = uc.reg_read(UC_X86_REG_RBX)
                assert word == ((tag + 5) << 25) | payload
                cases.append({'context': context, ('main_context_id' if tag == 11 else 'exec_or_dma'): main,
                              ('subunit_bitmap' if tag == 11 else 'dma_id'): bitmap, 'word': f'0x{word:08x}'})
    return {'driver_sha256': DIGEST, 'serializer': '0x6c80200',
            'execution_branch': hex(target), 'opcode': tag + 5,
            'cases_passed': len(cases), 'cases': cases,
            'compiler_pipeline_invoked': False, 'native_inference_verified': False,
            'limitations': 'Allocation/output helpers skipped; no SFR configuration or hardware execution.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    parser.add_argument("--tag", type=int, choices=(11, 12), default=11)
    args = parser.parse_args()
    print(json.dumps(verify(args.driver, args.tag), indent=2))
