#!/usr/bin/env python3
"""Execute isolated element-offset conversion in the pinned ELF using Unicorn.

No vendor loader, compiler pipeline or device access. The only linked helper
is the original scalar size dispatch, with its original jump table.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_RAX, UC_X86_REG_RIP

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
STACK, OBJECT, STOP = 0x20000000, 0x30000000, 0x40000000
# Independent expected widths indexed by the inspected type discriminant.
# None identifies a type whose size_in_bytes branch reports an error.
WIDTHS = [4, 2, 2, 1, 1, 0.5, 1, 8, 1, 0.5, None, 1,
          None, 1, 2, 4, 8, 1, 1, 4, 0.5, 1, 1, 8]


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as f:
        elf = ELFFile(f)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections()
                    if s['sh_type'] != 'SHT_NOBITS']
        reloc = {r['r_offset']: r['r_addend']
                 for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                 if r['r_info_type'] == 8}
    def read(a, n):
        for base, data in sections:
            if base <= a and a+n <= base+len(data):
                return data[a-base:a-base+n]
        raise ValueError(f'unmapped range {a:#x}')
    assert reloc[0x723f288] == 0x6a0ae00
    assert reloc[0x723f230] == 0x6a0a2d0
    ranges = [(0x6a0ae00, 0x6a0aeaa), (0x6a0a2d0, 0x6a0a37d)]
    table = 0x159e0a8
    assert read(0x6a0a2d4, 7) == b'\x48\x8d\x0d\xcd\x3d\xb9\xfa'
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x6a0a000, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(0x6a0a000, b'\xcc'*4096)
    for start, end in ranges:
        uc.mem_write(start, read(start, end-start))
    uc.mem_map(table & ~4095, 4096, UC_PROT_READ)
    uc.mem_write(table, read(table, 24*4))
    uc.mem_map(0x723f000, 4096, UC_PROT_READ)
    uc.mem_write(0x723f230, struct.pack('<Q', 0x6a0a2d0))
    uc.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(OBJECT, 4096, UC_PROT_READ)
    uc.mem_map(STOP, 4096, UC_PROT_READ | UC_PROT_EXEC)
    rejected = []
    def guard(_uc, address, size, _user):
        if address in (0x6a0a300, 0x6a0a364):
            rejected.append(address)
            uc.emu_stop()
            return
        if not any(a <= address and address+size <= b for a,b in ranges):
            raise AssertionError(f'escaped fragment {address:#x}')
    def write_guard(_uc, _access, address, size, _value, _user):
        assert STACK <= address and address+size <= STACK+4096
    uc.hook_add(UC_HOOK_CODE, guard)
    uc.hook_add(UC_HOOK_MEM_WRITE, write_guard)
    cases = []
    for tag, width in enumerate(WIDTHS):
        for offset in (-2**40, -33, -3, -2, -1, 0, 1, 2, 3, 33, 2**32, 2**40):
            rejected.clear()
            uc.mem_write(OBJECT, struct.pack('<Q', tag))
            uc.mem_write(STACK+2048, struct.pack('<Q', STOP))
            uc.reg_write(UC_X86_REG_RDI, OBJECT)
            uc.reg_write(UC_X86_REG_RSI, offset & ((1 << 64)-1))
            uc.reg_write(UC_X86_REG_RSP, STACK+2048)
            uc.emu_start(0x6a0ae00, STOP, count=128)
            if width is None:
                assert rejected == [{10: 0x6a0a300, 12: 0x6a0a364}[tag]]
                cases.append({'type_tag': tag, 'elements': offset, 'result': 'unsupported_size_branch'})
                continue
            assert not rejected
            assert uc.reg_read(UC_X86_REG_RIP) == STOP
            magnitude = ((abs(offset)+1)//2 if width == 0.5 else abs(offset)*width)
            expected = magnitude if offset >= 0 else -magnitude
            actual = uc.reg_read(UC_X86_REG_RAX)
            if actual >= 1 << 63:
                actual -= 1 << 64
            assert actual == expected, (tag, offset, actual, expected)
            assert uc.reg_read(UC_X86_REG_RSP) == STACK+2056
            cases.append({'type_tag': tag, 'elements': offset, 'bytes': actual})
    return {'driver_sha256': DIGEST, 'conversion': '0x6a0ae00',
            'scalar_size_helper': '0x6a0a2d0', 'cases_passed': len(cases),
            'widths_by_type_tag': WIDTHS, 'cases': cases,
            'compiler_pipeline_invoked': False, 'native_inference_verified': False,
            'limitations': 'Isolated conversion only; unsupported-size branches stop before error formatting. '
            'No claim about overflow handling, complete tensor configuration or hardware execution.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    print(json.dumps(verify(parser.parse_args().driver), indent=2))
