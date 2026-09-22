#!/usr/bin/env python3
"""Check directly emitted DMA task control flow with synthetic TUC MMIO.

Requires Unicorn 2.1.4. No tensor DMA or inference is emulated. Real DMA
readback is checked separately by the rngd-boot dma-probe hardware example.
"""
import argparse
import json
import struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_PC

BASE, MMIO, EXIT = 0x200000, 0xc000000, 0x110c0


def verify(task):
    if len(task) not in (512, 1024):
        raise ValueError('expected 512- or 1024-byte task with appended descriptors')
    via = len(task) == 1024
    code_size = 0xec if via else 192
    descriptor_offsets = [512, 768] if via else [256]
    opcodes = [0x2c002106, 0x22010000]
    if via:
        opcodes += [0x2c20a30e, 0x22010000]
        assert task[536:544] == task[784:792], 'intermediate addresses differ'
    cases = []
    for tail in (0, 1, 62, 63):
        for mode in ('complete', 'busy', 'timeout'):
            uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            uc.mem_map(BASE, 4096)
            uc.mem_write(BASE, task)
            uc.mem_map(MMIO, 4096)
            uc.mem_map(0x11000, 4096)
            head = (tail + 1) % 64 if mode == 'busy' else tail
            uc.mem_write(MMIO + 0x20, struct.pack('<QQ', head, tail))
            writes = []
            def write(_uc, _access, address, size, value, _user):
                if not MMIO <= address < MMIO + 4096:
                    raise AssertionError(f'unexpected write at {address:#x}')
                writes.append((address, size, value))
                if address == MMIO + 0x28 and mode == 'complete':
                    uc.mem_write(MMIO + 0x20, struct.pack('<Q', value))
            def guard(_uc, address, _size, _user):
                if address == EXIT:
                    uc.emu_stop()
                elif not BASE <= address < BASE + code_size:
                    raise AssertionError(f'unexpected instruction at {address:#x}')
            uc.hook_add(UC_HOOK_MEM_WRITE, write)
            uc.hook_add(UC_HOOK_CODE, guard)
            uc.emu_start(BASE, EXIT, timeout=0, count=6_000_000)
            assert uc.reg_read(UC_ARM64_REG_PC) == EXIT
            status = uc.reg_read(UC_ARM64_REG_X0)
            assert status == {'complete': 0, 'busy': 1, 'timeout': 2}[mode]
            if mode == 'busy':
                assert writes == []
            else:
                expected = []
                for bank, offset in enumerate(descriptor_offsets):
                    expected.append((MMIO + 0x200 + bank*32, 8, BASE + offset))
                    expected.extend((MMIO + 0x208 + bank*32 + i*8, 8, 0xffffffff) for i in range(3))
                expected.extend((MMIO + 0x100 + ((tail+i)%64)*4, 4, op) for i,op in enumerate(opcodes))
                expected.append((MMIO + 0x28, 8, (tail+len(opcodes))%64))
                assert writes == expected, writes
            cases.append({'tail': tail, 'mode': mode, 'status': status})
    return {'task_bytes': len(task), 'transfers': len(descriptor_offsets), 'cases': cases, 'native_inference_verified': False,
            'dma_emulated': False, 'compiler_pipeline_invoked': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--task', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.task.read_bytes()), indent=2))
