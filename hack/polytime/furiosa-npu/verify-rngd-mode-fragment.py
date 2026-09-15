#!/usr/bin/env python3
"""Compare an isolated RNGD mode-conversion fragment to its recovered formula.

Requires unicorn==2.1.4 and pyelftools==0.30. Does not invoke, load through the
host dynamic loader, or compile a model with the vendor driver. Only the
pinned 54-byte x86 function and its read-only tables enter the emulator.
This is a reverse-engineering check, not a native NPU inference test.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_RAX

DIGEST = "32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049"
START, END = 0x6C8C660, 0x6C8C696
TABLE_START = 0x15AA508
STACK, RETURN = 0x20000000, 0x20002000


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("unidentified driver ELF")
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']
    def read(address, size):
        for base, data in sections:
            if base <= address and address + size <= base + len(data):
                return data[address-base:address-base+size]
        raise ValueError("unmapped ELF range")

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    # Only the function bytes are executable. The rest of the page traps.
    uc.mem_map(START & ~4095, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(START & ~4095, b'\xcc' * 4096)
    uc.mem_write(START, read(START, END-START))
    uc.mem_map(TABLE_START & ~4095, 4096, UC_PROT_READ)
    uc.mem_write(TABLE_START, read(TABLE_START, 22*4))
    uc.mem_write(0x15AAC38, read(0x15AAC38, 10))
    uc.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(RETURN, 4096, UC_PROT_READ | UC_PROT_EXEC)
    def guard(_uc, address, _size, _user):
        if not START <= address < END:
            raise RuntimeError(f"fragment escaped to {address:#x}")
    uc.hook_add(UC_HOOK_CODE, guard)
    converted = [0, 1, 2, 4, 5, 6, 7, 8, 9, 10]
    rows = []
    for tag in range(22):
        values = range(10 if tag == 14 else 16)
        results = []
        for value in values:
            uc.reg_write(UC_X86_REG_RDI, tag)
            uc.reg_write(UC_X86_REG_RSI, value)
            uc.reg_write(UC_X86_REG_RAX, 0xdeadbeef)
            uc.reg_write(UC_X86_REG_RSP, STACK + 2048)
            uc.mem_write(STACK + 2048, struct.pack('<Q', RETURN))
            uc.emu_start(START, RETURN, timeout=100000, count=32)
            if uc.reg_read(UC_X86_REG_RSP) != STACK + 2056:
                raise RuntimeError("fragment failed to return within instruction budget")
            result = uc.reg_read(UC_X86_REG_RAX)
            expected = value & 1 if tag in (4,5,6,7,21) else converted[value] if tag == 14 else value
            if result != expected:
                raise AssertionError((tag, value, result, expected))
            results.append(result)
        rows.append({'internal_tag': tag, 'input_start': 0, 'outputs': results})
    return {'driver_sha256': DIGEST, 'function': hex(START),
            'cases_passed': sum(len(r['outputs']) for r in rows),
            'compiler_pipeline_invoked': False, 'native_inference_verified': False,
            'rows': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.driver), indent=2))


if __name__ == '__main__':
    main()
