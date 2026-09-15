#!/usr/bin/env python3
"""Check packed FXP source decoding with isolated official x86 fragments.

Requires unicorn==2.1.4 and pyelftools==0.30. No vendor compiler pipeline,
loader, device bridge or NPU inference executes.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RBX, UC_X86_REG_R14, UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_RBP, UC_X86_REG_RAX, UC_X86_REG_RCX

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
FRAGMENTS = (
    ('add_source', 0x6c79c71, 0x6c79cc8, 0, 0, 14),
    ('lshift_source', 0x6c79ceb, 0x6c79d41, 0, 4, 16),
    ('mul_source', 0x6c79d62, 0x6c79dba, 1, 0, 18),
    ('rshift_source', 0x6c79ddb, 0x6c79e31, 1, 4, 20),
    ('cluster_io_source', 0x6c79e52, 0x6c79ea6, 2, 0, 22),
)
STACK, INPUT = 0x20000000, 0x20002000


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections()
                    if s['sh_type'] != 'SHT_NOBITS']
    def read(address, size):
        for base, data in sections:
            if base <= address and address + size <= base + len(data):
                return data[address-base:address-base+size]
        raise ValueError('unmapped ELF range')

    rows = []
    for name, start, end, byte_index, shift, output in FRAGMENTS:
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(start & ~4095, 4096, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(start & ~4095, b'\xcc' * 4096)
        uc.mem_write(start, read(start, end-start))
        uc.mem_map(0x15a8000, 4096, UC_PROT_READ)
        uc.mem_write(0x15a8310, read(0x15a8310, 5*6*4))
        uc.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(INPUT, 4096, UC_PROT_READ)
        def guard(_uc, address, _size, _user):
            if not start <= address < end:
                raise RuntimeError(f'fragment escaped to {address:#x}')
        uc.hook_add(UC_HOOK_CODE, guard)
        count = 0
        for value in range(256):
            expected = (value >> shift) & 7
            if expected >= 6:
                continue  # Invalid-pattern formatting takes a different path.
            uc.mem_write(INPUT, bytes([value]*3))
            uc.mem_write(STACK, b'\xff'*32)
            uc.reg_write(UC_X86_REG_RBX, INPUT)
            uc.reg_write(UC_X86_REG_R14, value)
            uc.reg_write(UC_X86_REG_RSP, STACK)
            uc.emu_start(start, end, timeout=100000, count=32)
            if uc.reg_read(UC_X86_REG_RIP) != end:
                raise RuntimeError('instruction budget exhausted')
            result = struct.unpack('<H', uc.mem_read(STACK+output, 2))[0]
            if result != expected << 8:
                raise AssertionError((name, value, result, expected))
            count += 1
        rows.append({'field': name, 'start': hex(start), 'end': hex(end),
                     'low_bit': byte_index*8+shift, 'cases_passed': count})
    add_modes = []
    start, end = 0x1D670A3, 0x1D670BD
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(start & ~4095, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(start & ~4095, b'\xcc' * 4096)
    uc.mem_write(start, read(start, end-start))
    uc.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(INPUT, 4096, UC_PROT_READ)
    def add_guard(_uc, address, _size, _user):
        if not start <= address < end:
            raise RuntimeError(f'add fragment escaped to {address:#x}')
    uc.hook_add(UC_HOOK_CODE, add_guard)
    for subtract in range(2):
        for saturated in range(2):
            uc.mem_write(INPUT, bytes((subtract, saturated)))
            uc.reg_write(UC_X86_REG_RBP, INPUT + 1)
            uc.reg_write(UC_X86_REG_RSP, STACK)
            uc.emu_start(start, end, timeout=100000, count=32)
            result = uc.reg_read(UC_X86_REG_RAX) & 255
            expected = 1 + 2 * subtract + saturated
            if (uc.reg_read(UC_X86_REG_RIP) != end or result != expected
                    or uc.reg_read(UC_X86_REG_RCX) & 255 != 9
                    or uc.mem_read(STACK+0x80, 1) != b'\x06'):
                raise AssertionError('fixed-point add lowering mismatch')
            add_modes.append({'subtract': bool(subtract),
                              'saturated': bool(saturated), 'mode': result})
    start, end = 0x1D670D5, 0x1D670EA
    uc.mem_write(start & ~4095, b'\xcc' * 4096)
    uc.mem_write(start, read(start, end-start))
    multiply_modes = []
    for tag, name in enumerate(('Fixedpoint', 'Integer')):
        uc.mem_write(INPUT, bytes((tag,)))
        uc.reg_write(UC_X86_REG_RBP, INPUT + 1)
        uc.reg_write(UC_X86_REG_RSP, STACK)
        uc.emu_start(start, end, timeout=100000, count=32)
        result = uc.reg_read(UC_X86_REG_RAX) & 255
        if (uc.reg_read(UC_X86_REG_RIP) != end or result != tag + 1
                or uc.reg_read(UC_X86_REG_RCX) & 255 != 11
                or uc.mem_read(STACK+0x80, 1) != b'\x08'):
            raise AssertionError('fixed-point multiply lowering mismatch')
        multiply_modes.append({'input_tag': tag, 'name': name, 'mode': result})
    shift_modes = []
    for kind, start, end, mode_tag, unit_tag, outputs in (
        ('left', 0x1D670BF, 0x1D670D3, 10, 7, (2, 1)),
        ('right', 0x1D670EC, 0x1D67113, 12, 9, (2, 1, 3)),
    ):
        uc.mem_write(start & ~4095, b'\xcc' * 4096)
        uc.mem_write(start, read(start, end-start))
        for tag, expected in enumerate(outputs):
            uc.mem_write(INPUT, bytes((tag,)))
            uc.reg_write(UC_X86_REG_RBP, INPUT + 1)
            uc.reg_write(UC_X86_REG_RSP, STACK)
            uc.emu_start(start, end, timeout=100000, count=32)
            result = uc.reg_read(UC_X86_REG_RAX) & 255
            if (uc.reg_read(UC_X86_REG_RIP) != end or result != expected
                    or uc.reg_read(UC_X86_REG_RCX) & 255 != mode_tag
                    or uc.mem_read(STACK+0x80, 1) != bytes((unit_tag,))):
                raise AssertionError('fixed-point shift lowering mismatch')
            shift_modes.append({'direction': kind, 'input_tag': tag, 'mode': result})
    return {'driver_sha256': DIGEST, 'rows': rows,
            'shift_mode_cases': shift_modes, 'shift_mode_cases_passed': len(shift_modes),
            'add_mode_cases': add_modes, 'add_mode_cases_passed': len(add_modes),
            'multiply_mode_cases': multiply_modes,
            'multiply_mode_cases_passed': len(multiply_modes),
            'cases_passed': sum(r['cases_passed'] for r in rows),
            'compiler_pipeline_invoked': False, 'native_inference_verified': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    print(json.dumps(verify(parser.parse_args().driver), indent=2))
