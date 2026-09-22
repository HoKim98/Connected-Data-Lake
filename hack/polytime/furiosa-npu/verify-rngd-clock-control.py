#!/usr/bin/env python3
"""Execute pinned firmware clock queue leaves with synthetic MMIO in Unicorn.

This checks firmware control flow, not clock readiness or tensor execution.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC

SHA256 = 'f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--firmware', required=True, type=Path)
firmware = parser.parse_args().firmware.read_bytes()
assert hashlib.sha256(firmware).hexdigest() == SHA256


def machine():
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for address, size in [(0x10000, 0x10000), (0x200000, 0x2000),
                          (0xff000, 0x1000), (0xc000000, 0x1000),
                          (0x800000, 0x1000)]:
        u.mem_map(address, size)
    u.mem_write(0x10000, firmware)
    u.mem_write(0x1b668, struct.pack('<Q', 1))
    u.mem_write(0x1bec0, b'\0')
    u.reg_write(UC_ARM64_REG_SP, 0x202000)
    u.reg_write(UC_ARM64_REG_X30, 0x200000)
    return u


def run(u, entry):
    u.emu_start(entry, 0x200000, count=1000)
    assert u.reg_read(UC_ARM64_REG_PC) == 0x200000, hex(u.reg_read(UC_ARM64_REG_PC))


enqueue_cases = 0
for tail in (0, 31, 32, 63):
    for position in range(64):
        u = machine()
        u.mem_write(0x1b690, struct.pack('<QQ', tail, tail))
        u.reg_write(UC_ARM64_REG_X0, position)
        writes = []
        u.hook_add(UC_HOOK_MEM_WRITE,
                   lambda u, access, addr, size, value, data: writes.append((addr, size, value)))
        run(u, 0x19154)
        assert bytes(u.mem_read(0x1b670 + tail % 32, 1)) == bytes([position])
        assert struct.unpack('<QQ', u.mem_read(0x1b690, 16)) == (tail, tail + 1)
        assert all(0x10000 <= addr < 0x20000 or 0x200000 <= addr < 0x202000
                   for addr, size, value in writes), writes
        enqueue_cases += 1

consume_cases = 0
for head, tail in ((0, 4), (60, 2), (17, 17)):
    for position in range(64):
        u = machine()
        u.mem_write(0x1b690, struct.pack('<QQ', 31, 32))
        u.mem_write(0x1b68f, bytes([position]))
        u.mem_write(0xc000020, struct.pack('<I', head))
        u.mem_write(0xc000028, struct.pack('<I', tail))
        clock_writes = []
        ticks = [0]

        def read(u, access, addr, size, value, data):
            if addr == 0xc000090:
                ticks[0] += 2000
                u.mem_write(addr, struct.pack('<Q', ticks[0]))

        def write(u, access, addr, size, value, data):
            if addr == 0x800c18:
                assert size == 4
                clock_writes.append(value)
            else:
                assert 0x10000 <= addr < 0x20000 or 0x200000 <= addr < 0x202000

        u.hook_add(UC_HOOK_MEM_READ, read)
        u.hook_add(UC_HOOK_MEM_WRITE, write)
        run(u, 0x153d8)
        consumed = ((position - head) & 63) >= ((tail - head) & 63)
        assert clock_writes == ([0xa601, 0xa001] if consumed else [])
        assert struct.unpack('<Q', u.mem_read(0x1b690, 8))[0] == 31 + consumed
        consume_cases += 1

print(json.dumps({'firmware_sha256': SHA256, 'enqueue_cases_passed': enqueue_cases,
                  'consume_cases_passed': consume_cases,
                  'compiler_pipeline_invoked': False, 'native_inference_verified': False}))
