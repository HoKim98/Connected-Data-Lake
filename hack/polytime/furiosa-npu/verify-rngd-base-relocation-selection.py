#!/usr/bin/env python3
"""Check original dynamic-base selector branches, not a complete relocation.

The empty-map cases execute the complete function. Positive cases execute
only its selector block after hash lookup, stopping before expression
construction. No vendor compiler pipeline or hardware execution is used.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RDI,
    UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_RIP,
)

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('driver', type=Path)
path = parser.parse_args().driver
sha = hashlib.sha256(path.read_bytes()).hexdigest()
assert sha == '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
with path.open('rb') as stream:
    elf = ELFFile(stream)
    sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections()
                if s['sh_type'] != 'SHT_NOBITS']

def read(address, length):
    for base, data in sections:
        if base <= address and address + length <= base + len(data):
            return data[address-base:address-base+length]
    raise ValueError(hex(address))

# Link selector numbers to names using the consumer's original switch table.
table = 0x134e250
assert [table + value for value in struct.unpack('<4i', read(table, 16))] == [
    0x192ab60, 0x192abc0, 0x192ab80, 0x192aba0]
for address, name in [(0x136fc54, b'main_register_map.fetch_unit.base'),
                      (0x136fc75, b'main_register_map.commit_unit.base'),
                      (0x16222e0, b'sub_register_map.fetch_unit.base'),
                      (0x136fc97, b'sub_register_map.commit_unit.base')]:
    assert read(address, len(name)) == name
assert read(0x1667a61, 9) == b'\x01(\xc0\x04) + \xc0'

u = Uc(UC_ARCH_X86, UC_MODE_64)
for page in (0x1d4b000, 0x136e000, 0x20000000):
    u.mem_map(page, 4096)
u.mem_write(0x1d4b830, read(0x1d4b830, 0x530))
u.mem_write(0x136e198, read(0x136e198, 16))
record, output, stack, stop = 0x20000100, 0x20000400, 0x20000e00, 0x20000000
mask = (1 << 64) - 1

def reset():
    u.mem_write(record, bytes(256))
    u.mem_write(output, b'\xa5' * 64)
    u.mem_write(stack, struct.pack('<Q', stop))
    for register, value in [(UC_X86_REG_RSP, stack), (UC_X86_REG_RSI, record),
                            (UC_X86_REG_RDI, output), (UC_X86_REG_RBX, output)]:
        u.reg_write(register, value)

def put(offset, value):
    u.mem_write(record + offset, struct.pack('<Q', value & mask))

cases = []
for selector in range(4):
    reset()
    u.reg_write(UC_X86_REG_RDX, selector)
    u.emu_start(0x1d4b830, stop, count=64)
    assert u.reg_read(UC_X86_REG_RIP) == stop
    assert u.reg_read(UC_X86_REG_RSP) == stack + 8
    assert bytes(u.mem_read(output, 64)) == b'\xff' * 8 + b'\xa5' * 56
    cases.append({'selector': selector, 'empty_map_result': -1})

fields = [('main_fetch', 0x18), ('main_commit', 0x38),
          ('sub_fetch', 0x78), ('sub_commit', 0x98)]
for selector, (name, offset) in enumerate(fields):
    for value in (0, 0x1000, 0x123456789):
        reset()
        for _, other in fields:
            put(other, 0xfeed0000 + other)
        put(offset, value)
        u.reg_write(UC_X86_REG_RAX, selector)
        u.emu_start(0x1d4b8ff, 0x1d4b95c, count=32)
        assert u.reg_read(UC_X86_REG_RIP) == 0x1d4b95c
        assert u.reg_read(UC_X86_REG_RAX) == value
        cases.append({'field': name, 'record_offset': hex(offset), 'value': value})

for selector, missing, endpoint in [(0, 0, 0x1d4bd13), (1, 0, 0x1d4bd20),
                                    (2, 0x60, 0x1d4bd06),
                                    (1, 0x20, 0x1d4b95c), (3, 0x80, 0x1d4b95c)]:
    reset()
    put(missing, -1)
    u.reg_write(UC_X86_REG_RAX, selector)
    u.emu_start(0x1d4b8ff, endpoint, count=32)
    assert u.reg_read(UC_X86_REG_RIP) == endpoint
    if endpoint == 0x1d4b95c:
        assert u.reg_read(UC_X86_REG_RAX) == 0
    cases.append({'selector': selector, 'missing_record': hex(missing),
                  'endpoint': hex(endpoint), 'zero_offset': endpoint == 0x1d4b95c})

print(json.dumps({'driver_sha256': sha, 'entry': '0x1d4b830',
                  'selector_entry': '0x1d4b8ff', 'cases_passed': len(cases),
                  'cases': cases, 'native_inference_verified': False,
                  'scope': 'Empty-map function and post-lookup selector only; hash lookup, expression evaluation and SFR writes excluded.'}, indent=2))
