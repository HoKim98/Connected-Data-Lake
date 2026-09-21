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
    if len(task) != 512:
        raise ValueError('expected 512-byte task with appended descriptor')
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
                elif not BASE <= address < BASE + 192:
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
                assert writes == [
                    (MMIO + 0x200, 8, BASE + 256),
                    (MMIO + 0x208, 8, 0xffffffff),
                    (MMIO + 0x210, 8, 0xffffffff),
                    (MMIO + 0x218, 8, 0xffffffff),
                    (MMIO + 0x100 + tail * 4, 4, 0x2c002106),
                    (MMIO + 0x100 + ((tail + 1) % 64) * 4, 4, 0x22010000),
                    (MMIO + 0x28, 8, (tail + 2) % 64),
                ], writes
            cases.append({'tail': tail, 'mode': mode, 'status': status})
    return {'cases': cases, 'native_inference_verified': False,
            'dma_emulated': False, 'compiler_pipeline_invoked': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--task', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.task.read_bytes()), indent=2))
