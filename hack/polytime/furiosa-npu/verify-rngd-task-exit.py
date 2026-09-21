#!/usr/bin/env python3
"""Execute a direct task exit against the pinned firmware's coroutine switch.

Requires Unicorn. This verifies register/stack control flow, not inference.
"""
import argparse
import hashlib
import json
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
import unicorn.arm64_const as arm


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware", required=True, type=Path)
    parser.add_argument("--task", required=True, type=Path)
    parser.add_argument("--status", type=int, default=0)
    args = parser.parse_args()
    firmware = args.firmware.read_bytes()
    assert hashlib.sha256(firmware).hexdigest() == (
        "f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486")
    task = args.task.read_bytes()
    assert len(task) == 16 and 0 <= args.status <= 255
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x11000, 4096)
    uc.mem_write(0x110c0, firmware[0x10c0:0x1104])
    for address, size in [(0x200000, 4096), (0x300000, 4096), (0x600000, 8192)]:
        uc.mem_map(address, size)
    uc.mem_write(0x300000, task)
    registers = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(19, 31)]
    restored = list(range(100, 111)) + [0x200000]
    saved = list(range(200, 212))
    uc.mem_write(0x600000, b"".join(x.to_bytes(8, "little") for x in restored))
    uc.reg_write(arm.UC_ARM64_REG_PSTATE, 4)  # EL1t, task uses SP_EL0.
    uc.reg_write(arm.UC_ARM64_REG_SP_EL1, 0x600000)
    uc.reg_write(arm.UC_ARM64_REG_SP, 0x602000)
    for reg, value in zip(registers, saved):
        uc.reg_write(reg, value)
    visited = []
    writes = []

    def code(_uc, address, _size, _data):
        assert 0x110c0 <= address < 0x11104 or 0x300000 <= address < 0x300010
        visited.append(address)

    def write(_uc, _access, address, size, _value, _data):
        assert 0x601fa0 <= address and address + size <= 0x602000
        writes.append((address, size))

    uc.hook_add(UC_HOOK_CODE, code)
    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    uc.emu_start(0x300000, 0x200000, count=100)
    assert uc.reg_read(arm.UC_ARM64_REG_PC) == 0x200000
    assert uc.reg_read(arm.UC_ARM64_REG_SP) == 0x600060
    assert uc.reg_read(arm.UC_ARM64_REG_X0) == args.status
    assert [uc.reg_read(reg) for reg in registers] == restored
    assert bytes(uc.mem_read(0x601fa0, 96)) == b"".join(x.to_bytes(8, "little") for x in saved)
    assert sum(size for _, size in writes) == 96
    assert 0x110e4 in visited and 0x11100 in visited
    print(json.dumps({"status": args.status, "instructions": len(visited),
                      "saved_stack_bytes": 96, "restored_registers": 12,
                      "returned_to_firmware": True,
                      "native_inference_verified": False}, indent=2))


if __name__ == "__main__":
    main()
