#!/usr/bin/env python3
"""Validate all-slice candidate readback control flow with synthetic SFRs.

Generate the task with --sfr-readback --all-slices (context 0). This does
not emulate tensor execution or prove hardware SFR semantics.
"""
import argparse
import json
import struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_X0

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--task', type=Path, required=True)
parser.add_argument('--map-bytes', type=int, choices=(352, 1320), default=352)
args = parser.parse_args()
task = args.task.read_bytes()
map_bytes = args.map_bytes
assert len(task) == 1024 + map_bytes
results = []
for mismatch, expected in [(None, 0), (0, 4), (63, 4), (64, 0)]:
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for addr, size in [(0x200000, 4096), (0x2ff000, 4096),
                       (0x11000, 4096), (0xc000000, 4096)]:
        u.mem_map(addr, size)
    u.mem_write(0x200000, task)
    u.reg_write(UC_ARM64_REG_SP, 0x300000)
    for physical in range(65):
        base = 0xe000000 + physical * 0x10000
        u.mem_map(base, 8192)
        u.mem_write(base, bytes([physical]))
    reads = []
    publications = []

    def write(u, access, addr, size, value, data):
        if addr == 0xc000028:
            assert size == 8 and value == 1
            publications.append(value)
            assert struct.unpack('<I', u.mem_read(0xc000100, 4))[0] == 0x08400000
            argument = struct.unpack('<Q', u.mem_read(0xc000240, 8))[0]
            assert argument >> 24 == ((0xff1000 << 8) | (map_bytes // 8))
            source = argument & 0xffffff
            config = bytes(u.mem_read(source, map_bytes))
            assert config == task[1024:]
            for physical in range(65):
                block = bytearray(config)
                if physical == mismatch:
                    block[-1] ^= 1
                u.mem_write(0xe001000 + physical * 0x10000, bytes(block))
            u.mem_write(0xc000020, struct.pack('<Q', value))
        else:
            assert 0x2ff000 <= addr < 0x300000 or 0xc000000 <= addr < 0xc001000

    def read(u, access, addr, size, value, data):
        if 0xe000000 <= addr < 0xe410000:
            assert size == 1
            offset = addr & 0xffff
            assert offset == 0 or 0x1000 <= offset < 0x1000 + map_bytes
            reads.append(addr)

    u.hook_add(UC_HOOK_MEM_WRITE, write)
    u.hook_add(UC_HOOK_MEM_READ, read)
    u.emu_start(0x200000, 0x110c0, count=1000000)
    assert u.reg_read(UC_ARM64_REG_PC) == 0x110c0
    assert u.reg_read(UC_ARM64_REG_X0) == expected
    assert u.reg_read(UC_ARM64_REG_SP) == 0x300000
    assert publications == [1]
    if expected == 0:
        assert len(reads) == 65 + 64 * map_bytes
    assert not any(a >= 0xe401000 for a in reads)
    results.append({'mismatched_physical_slice': mismatch, 'status': expected, 'reads': len(reads)})
print(json.dumps({'map_bytes': map_bytes, 'cases': results, 'cases_passed': len(results), 'native_inference_verified': False}, indent=2))
