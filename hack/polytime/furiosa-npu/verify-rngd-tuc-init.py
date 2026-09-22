#!/usr/bin/env python3
"""Execute runtime tuc_init and constrain all accesses to RAM or queue reads.

Applies the object's two ADRP/ADD relocation pairs for interrupt_handler.
This does not execute firmware initialization or infer TU readiness.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_X30, UC_ARM64_REG_PC

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('object', type=Path)
path = p.parse_args().object
sha = hashlib.sha256(path.read_bytes()).hexdigest()
assert sha == 'f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b'
with path.open('rb') as f:
    elf = ELFFile(f)
    code = bytearray(elf.get_section_by_name('.text').data())
    relocs = {r['r_offset']: (r['r_info_type'], r['r_addend'])
              for r in elf.get_section_by_name('.rela.text').iter_relocations()}
for off in (0xee0, 0xf00):
    assert relocs[off] == (275, 0x2a0)
    assert relocs[off+8] == (277, 0x2a0)
    assert struct.unpack_from('<I', code, off)[0] == 0x90000000
    assert struct.unpack_from('<I', code, off+8)[0] == 0x91000000
    struct.pack_into('<I', code, off+8, 0x91000000 | (0x2a0 << 10))

cases = []
for initialized in (0, 1):
    for head, tail in ((0, 0), (63, 2), (17, 17)):
        u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for addr, length in ((0x40000000, 0x2000), (0xfb000, 0x5000),
                             (0xc000000, 0x1000), (0x200000, 0x2000)):
            u.mem_map(addr, length)
        u.mem_write(0x40000000, bytes(code))
        u.mem_write(0xfb000, b'\xa5' * 0x5000)
        def put(a, v): u.mem_write(a, struct.pack('<Q', v))
        def get(a): return struct.unpack('<Q', u.mem_read(a, 8))[0]
        put(0xfb000 + 16680, initialized)
        put(0xfb000 + 20448, 1)
        put(0xfb000 + 20456, 2)
        put(0xc000020, head)
        put(0xc000028, tail)
        u.reg_write(UC_ARM64_REG_SP, 0x202000)
        u.reg_write(UC_ARM64_REG_X30, 0x200000)
        reads, writes = [], []
        u.hook_add(UC_HOOK_MEM_READ, lambda u,a,b,s,v,d: reads.append((b,s)))
        u.hook_add(UC_HOOK_MEM_WRITE, lambda u,a,b,s,v,d: writes.append((b,s)))
        u.emu_start(0x40000e40, 0x200000, count=1000)
        assert u.reg_read(UC_ARM64_REG_PC) == 0x200000
        assert u.reg_read(UC_ARM64_REG_SP) == 0x202000
        assert all(0xfb000 <= a and a+s <= 0x100000 or
                   0x200000 <= a and a+s <= 0x202000 for a,s in writes)
        assert all(0xfb000 <= a and a+s <= 0x100000 or
                   0x200000 <= a and a+s <= 0x202000 or
                   (a,s) in [(0xc000020,8),(0xc000028,8)] for a,s in reads)
        mmio = [(a,s) for a,s in reads if a >= 0xc000000]
        assert mmio == ([(0xc000020,8),(0xc000028,8)] if not initialized else [])
        assert get(0xffff8) == 0x400002a0
        assert get(0xffee0) == 0
        if not initialized:
            assert get(0xff100) == head and get(0xff108) == tail
            assert get(0xff158) == tail
            for slot in range(32):
                assert bytes(u.mem_read(0xfc880 + 32*slot, 32)) == b'\x01\x01' + bytes(30)
        cases.append({'initialized': initialized, 'head': head, 'tail': tail,
                      'mmio_reads': [hex(a) for a,s in mmio], 'mmio_writes': 0})
print(json.dumps({'object_sha256': sha, 'entry_offset': '0xe40',
                  'cases_passed': len(cases), 'cases': cases,
                  'native_inference_verified': False,
                  'scope': 'Runtime tuc_init only, excluding firmware boot and tensor execution.'}, indent=2))
