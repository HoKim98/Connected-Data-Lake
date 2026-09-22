#!/usr/bin/env python3
"""Verify isolated packet-word arithmetic with original x86 code in Unicorn.

The global-parameter getter is replaced with an explicit fixture pointer.
No vendor loader, compiler, allocator or device operation is invoked.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSP, UC_X86_REG_RAX, UC_X86_REG_RIP

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
STACK, OBJECT, PARAMETERS, STOP = 0x20000000, 0x30000000, 0x30001000, 0x40000000


def verify(path):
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
        raise ValueError(f'unmapped range {a:#x}')
    ranges = [(0x63ada10, 0x63ada20), (0x62e8890, 0x62e88f4),
              (0x6a0cd00, 0x6a0cd43), (0x6a0a2d0, 0x6a0a300)]
    slots = {0x723c030: 0x63ada10, 0x723b238: 0x62e8890,
             0x723f370: 0x6a0cd00, 0x723f230: 0x6a0a2d0,
             0x72425e8: 0x6cbbfb0}
    for slot, target in slots.items():
        assert reloc[slot] == target
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    pages = set()
    def map_page(a, protection):
        page = a & ~4095
        if page not in pages:
            uc.mem_map(page, 4096, protection)
            pages.add(page)
    for start, end in ranges:
        map_page(start, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(start, read(start, end-start))
    # Error entries are stop points, never executed. The parameter getter is
    # hooked before execution, so its lazy initialization is not mapped.
    for a in (0x62e88f4, 0x62e8939, 0x6a0cd43, 0x6cbbfb0, STOP):
        map_page(a, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(a, b'\xcc')
    for slot, target in slots.items():
        map_page(slot, UC_PROT_READ)
        uc.mem_write(slot, struct.pack('<Q', target))
    map_page(0x159e0a8, UC_PROT_READ)
    uc.mem_write(0x159e0a8, read(0x159e0a8, 24*4))
    map_page(STACK, UC_PROT_READ | UC_PROT_WRITE)
    map_page(OBJECT, UC_PROT_READ)
    map_page(PARAMETERS, UC_PROT_READ)
    errors = []
    parameter_calls = []
    def guard(_uc, address, size, _user):
        if address == 0x6cbbfb0:
            parameter_calls.append(address)
            sp = uc.reg_read(UC_X86_REG_RSP)
            target = struct.unpack('<Q', uc.mem_read(sp, 8))[0]
            uc.reg_write(UC_X86_REG_RAX, PARAMETERS)
            uc.reg_write(UC_X86_REG_RSP, sp+8)
            uc.reg_write(UC_X86_REG_RIP, target)
        elif address in (0x62e88f4, 0x62e8939, 0x6a0cd43):
            errors.append({0x62e88f4: 'non_integral_or_zero_divisor',
                           0x62e8939: 'outside_nonzero_u16',
                           0x6a0cd43: 'byte_count_overflow'}[address])
            uc.emu_stop()
        elif not any(a <= address and address+size <= b for a,b in ranges):
            raise AssertionError(f'escaped fragment {address:#x}')
    def write_guard(_uc, _access, address, size, _value, _user):
        assert STACK <= address and address+size <= STACK+4096
    uc.hook_add(UC_HOOK_CODE, guard)
    uc.hook_add(UC_HOOK_MEM_WRITE, write_guard)
    cases = []
    for tag, bits in [(0, 32), (1, 16), (3, 8), (5, 4), (7, 64)]:
        for access in (0, 4, 8, 16):
            for elements in (0, 1, 2, 7, 8, 15, 16, 32, 64, 65535, 65536, 524280, 524288):
                errors.clear()
                parameter_calls.clear()
                uc.mem_write(OBJECT, struct.pack('<Q', tag))
                uc.mem_write(OBJECT+0x368, struct.pack('<Q', elements))
                uc.mem_write(PARAMETERS+0x58, struct.pack('<I', access))
                uc.mem_write(STACK+2048, struct.pack('<Q', STOP))
                uc.reg_write(UC_X86_REG_RDI, OBJECT)
                uc.reg_write(UC_X86_REG_RSP, STACK+2048)
                try:
                    uc.emu_start(0x63ada10, STOP, count=256)
                except Exception as error:
                    raise RuntimeError((tag, access, elements, hex(uc.reg_read(UC_X86_REG_RIP)))) from error
                byte_count = (elements*bits+7)//8
                expected_error = ('non_integral_or_zero_divisor' if access == 0 or byte_count % access
                                  else 'outside_nonzero_u16' if not 1 <= byte_count//access <= 65535 else None)
                assert errors == ([expected_error] if expected_error else [])
                row = {'type_tag': tag, 'elements': elements, 'access_width': access}
                if expected_error:
                    row['error'] = expected_error
                else:
                    assert uc.reg_read(UC_X86_REG_RIP) == STOP
                    assert uc.reg_read(UC_X86_REG_RAX) == byte_count//access
                    assert uc.reg_read(UC_X86_REG_RSP) == STACK+2056
                    assert len(parameter_calls) == 2
                    row['words_per_packet'] = byte_count//access
                cases.append(row)
    return {'driver_sha256': DIGEST, 'getter': '0x63ada10', 'calculation': '0x62e8890',
            'cases_passed': len(cases), 'cases': cases,
            'substitutions': {'0x6cbbfb0': 'read-only fixture parameter pointer'},
            'compiler_pipeline_invoked': False, 'native_inference_verified': False,
            'limitations': 'Generic calculated branch only. Error entries intercepted before formatting; '
            'fixture parameter values do not establish installed hardware configuration.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    print(json.dumps(verify(parser.parse_args().driver), indent=2))
