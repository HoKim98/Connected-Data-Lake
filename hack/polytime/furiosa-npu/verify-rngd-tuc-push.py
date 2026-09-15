#!/usr/bin/env python3
"""Execute only the pinned AArch64 tuc_push fast path in Unicorn.

Requires pyelftools==0.30 and unicorn==2.1.4. This checks MMIO writes against
an independent formula; it does not emulate NPU arithmetic or run inference.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X30, UC_ARM64_REG_PC

DIGEST = 'f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b'
START, END = 0x13f0, 0x1488
STACK, RETURN, MMIO = 0x20000000, 0x30000000, 0xc000000


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified TUC object')
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_AARCH64':
            raise ValueError('unexpected architecture')
        code = elf.get_section_by_name('.text').data()[START:END]
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x1000, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(0x1000, struct.pack('<I', 0xd4200000) * 1024)
    uc.mem_write(START, code)
    uc.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(RETURN, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_map(0xff000, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(MMIO, 4096, UC_PROT_READ | UC_PROT_WRITE)
    writes = []
    def guard(_uc, address, _size, _user):
        if not START <= address < END:
            raise RuntimeError(f'fragment escaped: {address:#x}')
    def write_guard(_uc, _access, address, size, value, _user):
        if MMIO <= address < MMIO + 4096 or address == 0xff108:
            writes.append((address, size, value))
        elif not (STACK <= address and address + size <= STACK + 4096):
            raise RuntimeError(f'unexpected write: {address:#x}')
    uc.hook_add(UC_HOOK_CODE, guard)
    uc.hook_add(UC_HOOK_MEM_WRITE, write_guard)
    rows = []
    for tail in [0, 1, 62, 63, 64, 127, 128, 0xffffffff, 0x100000000]:
        for depth in [0, 1, 61]:
            if tail < depth:
                continue
            for command in [0x08000000, 0x22010000, 0x2c084188, 0xffffffff]:
                uc.mem_write(0xff100, struct.pack('<QQ', tail-depth, tail))
                uc.mem_write(0xff158, struct.pack('<Q', tail))
                uc.reg_write(UC_ARM64_REG_SP, STACK+2048)
                uc.reg_write(UC_ARM64_REG_X30, RETURN)
                uc.reg_write(UC_ARM64_REG_X0, command)
                writes.clear()
                uc.emu_start(START, RETURN, timeout=100000, count=64)
                assert uc.reg_read(UC_ARM64_REG_PC) == RETURN
                assert uc.reg_read(UC_ARM64_REG_SP) == STACK+2048
                expected = [(MMIO+0x100+4*(tail & 63), 4, command),
                            (0xff108, 8, tail+1), (MMIO+0x28, 8, (tail+1)&63)]
                assert writes == expected, (writes, expected)
                rows.append({'tail': tail, 'depth': depth, 'command': hex(command),
                             'writes': [[hex(a), n, hex(v)] for a,n,v in writes]})
    boundaries = []
    for depth, since_commit, target, expected_writes in [(62, 0, 0x1488, 0), (0, 15, 0x1510, 3)]:
        uc.mem_write(0xff100, struct.pack('<QQ', 128-depth, 128))
        uc.mem_write(0xff158, struct.pack('<Q', 128-since_commit))
        uc.reg_write(UC_ARM64_REG_SP, STACK+2048)
        uc.reg_write(UC_ARM64_REG_X30, RETURN)
        uc.reg_write(UC_ARM64_REG_X0, 0x08000000)
        writes.clear()
        try:
            uc.emu_start(START, RETURN, timeout=100000, count=64)
        except RuntimeError as error:
            if str(error) != f'fragment escaped: {target:#x}':
                raise
        else:
            raise AssertionError('expected slow-path boundary')
        assert len(writes) == expected_writes
        boundaries.append({'depth': depth, 'since_commit': since_commit,
                           'stopped_before': hex(target), 'writes_before_stop': len(writes)})
    allocation = verify_allocation(path)
    return {'reserved_allocation': verify_allocation(path, reserved=True), 'allocation': allocation, 'object_sha256': DIGEST, 'fragment': [hex(START), hex(END)],
            'cases_passed': len(rows), 'boundary_cases': boundaries, 'compiler_pipeline_invoked': False,
            'native_inference_verified': False, 'cases': rows,
            'limitations': 'Fast path only; no queue-pressure or commit-block calls, no tensor execution.'}


def verify_allocation(path, reserved=False):
    start, end = (0x1690, 0x16e0) if reserved else (0x11b0, 0x1248)
    with path.open('rb') as stream:
        code = ELFFile(stream).get_section_by_name('.text').data()[start:end]
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x1000, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(0x1000, struct.pack('<I', 0xd4200000) * 1024)
    uc.mem_write(start, code)
    uc.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(RETURN, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_map(0xff000, 4096, UC_PROT_READ | UC_PROT_WRITE)
    output = 0x40000000
    uc.mem_map(output, 4096, UC_PROT_READ | UC_PROT_WRITE)
    def guard(_uc, address, _size, _user):
        if not start <= address < end:
            raise RuntimeError(f'allocation escaped: {address:#x}')
    writes = []
    def write_guard(_uc, _access, address, size, value, _user):
        if address in (0xff118, 0xff160) or output <= address < output+256:
            writes.append((address, size, value))
        elif not (STACK <= address and address+size <= STACK+4096):
            raise RuntimeError(f'unexpected allocation write: {address:#x}')
    uc.hook_add(UC_HOOK_CODE, guard)
    uc.hook_add(UC_HOOK_MEM_WRITE, write_guard)
    rows = []
    for tail in [0, 1, 63, 64, 127, 0xffffffff, 0x100000000]:
        for count in [0, 1, 4, 63, 64]:
            uc.mem_write(0xff110, struct.pack('<QQ', tail, tail))
            uc.mem_write(0xff160, struct.pack('<Q', 7))
            uc.reg_write(UC_ARM64_REG_SP, STACK+2048)
            uc.reg_write(UC_ARM64_REG_X30, RETURN)
            uc.reg_write(UC_ARM64_REG_X0, output)
            uc.reg_write(UC_ARM64_REG_X1, count)
            writes.clear()
            uc.emu_start(start, RETURN, timeout=100000, count=1024)
            assert uc.reg_read(UC_ARM64_REG_PC) == RETURN
            assert uc.reg_read(UC_ARM64_REG_SP) == STACK+2048
            expected = []
            for i in range(count):
                expected.extend([(0xff118, 8, tail+i+1), (output+4*i, 4, (tail+i)&63)])
            if reserved:
                expected.append((0xff160, 8, 7+count))
            assert writes == expected
            rows.append({'tail': tail, 'count': count, 'registers': [(tail+i)&63 for i in range(count)]})
    if reserved:
        return {'cases_passed': len(rows), 'cases': rows, 'capacity_checks': False}
    uc.mem_write(0xff110, struct.pack('<QQ', 0, 64))
    uc.reg_write(UC_ARM64_REG_SP, STACK+2048)
    uc.reg_write(UC_ARM64_REG_X0, output)
    uc.reg_write(UC_ARM64_REG_X1, 1)
    writes.clear()
    try:
        uc.emu_start(start, RETURN, timeout=100000, count=1024)
    except RuntimeError as error:
        assert str(error) == 'allocation escaped: 0x1248'
    else:
        raise AssertionError('allocation must enter slow path when full')
    assert not writes
    return {'cases_passed': len(rows), 'cases': rows, 'full_pool_stops_before': '0x1248'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tuc_object', type=Path)
    print(json.dumps(verify(parser.parse_args().tuc_object), indent=2))
