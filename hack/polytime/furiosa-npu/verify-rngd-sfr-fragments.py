#!/usr/bin/env python3
"""Verify bounded SFR argument/slice fragments; never invoke a compiler pipeline.

Requires pyelftools==0.30 and unicorn==2.1.4. This is x86 fragment execution,
not NPU inference. External calls and error paths are not executed.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RSP, UC_X86_REG_RIP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_R12, UC_X86_REG_R15

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
STACK = 0x20000000


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']

    def fragment(start, end):
        code = next(data[start-base:end-base] for base, data in sections
                    if base <= start and end <= base + len(data))
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        base = start & ~4095
        uc.mem_map(base, 4096, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(base, b'\xcc' * 4096)
        uc.mem_write(start, code)
        uc.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
        def guard(_uc, address, _size, _user):
            if not start <= address < end:
                raise RuntimeError(f'fragment escaped: {address:#x}')
        uc.hook_add(UC_HOOK_CODE, guard)
        return uc

    rows = []
    start, end = 0x6c9ed40, 0x6c9ed70
    uc = fragment(start, end)
    for flag in [0, 1, 2, 255, 0xffffffff]:
        uc.reg_write(UC_X86_REG_RSP, STACK + 2048)
        uc.reg_write(UC_X86_REG_RDI, 0x30000000)
        uc.reg_write(UC_X86_REG_RSI, 0x40000000)
        uc.reg_write(UC_X86_REG_RDX, flag)
        uc.emu_start(start, end, timeout=100000, count=32)
        assert uc.reg_read(UC_X86_REG_RIP) == end
        descriptor = struct.unpack('<QQQ', uc.mem_read(uc.reg_read(UC_X86_REG_RSI), 24))
        assert descriptor == (0x40000000, 0x528 if flag else 0x160, 0x528)
        rows.append({'selector': flag, 'slice_length': descriptor[1], 'chunk_size': descriptor[2]})

    start, end = 0x18d946b, 0x18d94d0
    uc = fragment(start, end)
    words = []
    for size in [0, 8, 0x160, 0x528, 0x7f8]:
        for offset in [0, 0x1000, 0x1800, 0xffff, 0x10000, 0xff00ffff]:
            uc.mem_write(STACK, b'\xa5' * 4096)
            uc.reg_write(UC_X86_REG_RSP, STACK + 2048)
            uc.reg_write(UC_X86_REG_R12, size)
            uc.reg_write(UC_X86_REG_R15, offset)
            uc.emu_start(start, end, timeout=100000, count=32)
            assert uc.reg_read(UC_X86_REG_RIP) == end
            result = bytes(uc.mem_read(STACK + 2056, 8))
            assert result == struct.pack('<Q', (size // 8) << 24 | (offset + 0xff0000) << 32)
            words.append({'byte_len': size, 'sfr_offset': hex(offset), 'argument_hex': result.hex()})
    return {'driver_sha256': DIGEST, 'compiler_pipeline_invoked': False,
            'native_inference_verified': False, 'cases_passed': len(rows) + len(words),
            'slice_descriptor_cases': rows, 'argument_cases': words,
            'limitations': 'Valid aligned lengths only; allocation, external calls, relocation and device execution excluded.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    print(json.dumps(verify(parser.parse_args().driver), indent=2))
