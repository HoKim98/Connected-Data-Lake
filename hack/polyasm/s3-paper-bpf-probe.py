#!/usr/bin/env python3
"""Probe the exact Linux BPF load/test-run boundary used by PolyASM."""

from __future__ import annotations

import argparse
import ctypes
import os
from pathlib import Path
import platform
import re
import struct


BPF_PROG_LOAD = 5
BPF_PROG_TEST_RUN = 10
BPF_PROG_TYPE_SOCKET_FILTER = 1
BPF_ATTRIBUTE_BYTES = 160
EXPECTED_CAPABILITIES = (1 << 12) | (1 << 39)  # NET_ADMIN | BPF
SYS_BPF = {"aarch64": 280, "riscv64": 280, "x86_64": 321}


def status_fields(payload: str) -> dict[str, str]:
    fields = {}
    for line in payload.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields[key] = value.strip()
    return fields


def verify_sandbox(payload: str, uid: int, gid: int) -> None:
    fields = status_fields(payload)
    expected_uid = "\t".join([str(uid)] * 4)
    expected_gid = "\t".join([str(gid)] * 4)
    if fields.get("Uid") != expected_uid or fields.get("Gid") != expected_gid:
        raise ValueError("S3 BPF probe UID/GID identity differs")
    expected_caps = f"{EXPECTED_CAPABILITIES:016x}"
    for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        if fields.get(name) != expected_caps:
            raise ValueError(f"S3 BPF probe {name} differs")
    if fields.get("NoNewPrivs") != "1":
        raise ValueError("S3 BPF probe lost no-new-privileges")


def syscall_bpf(command: int, attribute: ctypes.Array[ctypes.c_char]) -> int:
    number = SYS_BPF.get(platform.machine())
    if number is None:
        raise OSError("unsupported S3 BPF probe architecture")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc.syscall(
        ctypes.c_long(number),
        ctypes.c_long(command),
        ctypes.c_void_p(ctypes.addressof(attribute)),
        ctypes.c_ulong(len(attribute)),
    )


def run_probe(uid: int, gid: int) -> None:
    verify_sandbox(Path("/proc/self/status").read_text(encoding="ascii"), uid, gid)
    program = ctypes.create_string_buffer(bytes((
        0xB7, 0, 0, 0, 0, 0, 0, 0,
        0x95, 0, 0, 0, 0, 0, 0, 0,
    )))
    license_text = ctypes.create_string_buffer(b"GPL\0")
    verifier_log = ctypes.create_string_buffer(64 * 1024)
    load = ctypes.create_string_buffer(BPF_ATTRIBUTE_BYTES)
    struct.pack_into("<I", load, 0, BPF_PROG_TYPE_SOCKET_FILTER)
    struct.pack_into("<I", load, 4, len(program) // 8)
    struct.pack_into("<Q", load, 8, ctypes.addressof(program))
    struct.pack_into("<Q", load, 16, ctypes.addressof(license_text))
    struct.pack_into("<I", load, 24, 1)
    struct.pack_into("<I", load, 28, len(verifier_log))
    struct.pack_into("<Q", load, 32, ctypes.addressof(verifier_log))
    descriptor = syscall_bpf(BPF_PROG_LOAD, load)
    if descriptor < 0:
        error = ctypes.get_errno()
        log = bytes(verifier_log).split(b"\0", 1)[0].decode("utf-8", "replace")
        raise OSError(error, f"BPF_PROG_LOAD failed: {log[:256]}")
    try:
        input_data = ctypes.create_string_buffer(64)
        output_data = ctypes.create_string_buffer(64)
        test = ctypes.create_string_buffer(BPF_ATTRIBUTE_BYTES)
        struct.pack_into("<I", test, 0, descriptor)
        struct.pack_into("<I", test, 8, len(input_data))
        struct.pack_into("<I", test, 12, len(output_data))
        struct.pack_into("<Q", test, 16, ctypes.addressof(input_data))
        struct.pack_into("<Q", test, 24, ctypes.addressof(output_data))
        struct.pack_into("<I", test, 32, 1)
        result = syscall_bpf(BPF_PROG_TEST_RUN, test)
        if result != 0:
            error = ctypes.get_errno()
            raise OSError(error, "BPF_PROG_TEST_RUN failed")
        if struct.unpack_from("<I", test, 4)[0] != 0:
            raise ValueError("BPF_PROG_TEST_RUN returned a wrong value")
    finally:
        os.close(descriptor)
    print(
        "polyasm-s3-bpf-probe-v1 "
        f"uid={uid} gid={gid} caps={EXPECTED_CAPABILITIES:016x} "
        "no_new_privs=1 prog_load=pass prog_test_run=pass retval=0"
    )


def self_test() -> None:
    uid, gid = 1001, 1001
    caps = f"{EXPECTED_CAPABILITIES:016x}"
    valid = (
        f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
        f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n"
        + "".join(f"{name}:\t{caps}\n" for name in (
            "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"
        ))
        + "NoNewPrivs:\t1\n"
    )
    verify_sandbox(valid, uid, gid)
    mutations = (
        valid.replace(caps, "0000000000000000", 1),
        valid.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        valid.replace(f"Uid:\t{uid}", "Uid:\t0", 1),
    )
    for forged in mutations:
        try:
            verify_sandbox(forged, uid, gid)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted forged S3 BPF sandbox identity")
    if not re.fullmatch(r"[0-9a-f]{16}", caps) or set(SYS_BPF) != {
        "aarch64", "riscv64", "x86_64"
    }:
        raise AssertionError("S3 BPF probe constants changed")


def main() -> None:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--uid", type=int)
    parser.add_argument("--gid", type=int)
    args = parser.parse_args()
    if args.self_test:
        if args.uid is not None or args.gid is not None:
            parser.error("--self-test accepts no identity")
        self_test()
        return
    if args.uid is None or args.gid is None or args.uid <= 0 or args.gid <= 0:
        parser.error("--run requires positive --uid and --gid")
    run_probe(args.uid, args.gid)


if __name__ == "__main__":
    main()
