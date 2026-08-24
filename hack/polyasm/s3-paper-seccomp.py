#!/usr/bin/env python3
"""Derive the S3 worker profile by admitting only two raw BPF commands."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat


SOURCE_SHA256 = "cc374cf23846ce1f62f4dc807a8e2b8673c783c6f56cb475467621035d281e6c"
BPF_COMMANDS = (5, 10)  # BPF_PROG_LOAD, BPF_PROG_TEST_RUN


def unique_object(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError(f"duplicate seccomp key: {key}")
        output[key] = value
    return output


def transform(profile: dict) -> dict:
    rows = profile.get("syscalls")
    if not isinstance(rows, list):
        raise ValueError("seccomp profile has no syscall rows")
    bpf_rows = [row for row in rows if "bpf" in row.get("names", [])]
    if len(bpf_rows) != 2 or {row.get("action") for row in bpf_rows} != {
        "SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO"
    }:
        raise ValueError("host seccomp BPF authority changed")
    for row in bpf_rows:
        row["names"] = [name for name in row["names"] if name != "bpf"]
        if not row["names"]:
            rows.remove(row)
    for command in BPF_COMMANDS:
        rows.append({
            "names": ["bpf"],
            "action": "SCMP_ACT_ALLOW",
            "args": [{
                "index": 0,
                "value": command,
                "valueTwo": 0,
                "op": "SCMP_CMP_EQ",
            }],
            "comment": "PolyASM S3 exact raw-BPF boundary",
            "includes": {},
            "excludes": {},
        })
    verify(profile)
    return profile


def verify(profile: dict) -> None:
    bpf_rows = [
        row for row in profile["syscalls"] if "bpf" in row.get("names", [])
    ]
    commands = []
    for row in bpf_rows:
        args = row.get("args")
        if (
            row.get("names") != ["bpf"]
            or row.get("action") != "SCMP_ACT_ALLOW"
            or not isinstance(args, list)
            or len(args) != 1
            or args[0].get("index") != 0
            or args[0].get("op") != "SCMP_CMP_EQ"
            or args[0].get("valueTwo") != 0
        ):
            raise ValueError("derived seccomp BPF row is not exact")
        commands.append(args[0].get("value"))
    if tuple(sorted(commands)) != BPF_COMMANDS:
        raise ValueError("derived seccomp admits the wrong BPF commands")


def write_profile(source: Path, output: Path) -> None:
    payload = source.read_bytes()
    if hashlib.sha256(payload).hexdigest() != SOURCE_SHA256:
        raise ValueError("host seccomp source digest changed")
    profile = json.loads(
        payload.decode("utf-8", errors="strict"),
        object_pairs_hook=unique_object,
    )
    derived = transform(profile)
    encoded = (json.dumps(derived, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor = os.open(
        output,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o444,
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(encoded)
    metadata = output.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError("derived seccomp profile is not a single-link file")
    verify(json.loads(output.read_text(encoding="utf-8")))


def self_test() -> None:
    names = [
        "bpf", "fanotify_init", "lookup_dcookie", "perf_event_open",
        "quotactl", "setdomainname", "sethostname", "setns",
    ]
    profile = {"syscalls": [
        {
            "names": names.copy(), "action": "SCMP_ACT_ALLOW",
            "includes": {"caps": ["CAP_SYS_ADMIN"]}, "excludes": {},
        },
        {
            "names": names.copy(), "action": "SCMP_ACT_ERRNO",
            "includes": {}, "excludes": {"caps": ["CAP_SYS_ADMIN"]},
        },
    ]}
    derived = transform(profile)
    verify(derived)
    if any(
        "bpf" in row.get("names", []) and len(row["names"]) != 1
        for row in derived["syscalls"]
    ):
        raise AssertionError("derived seccomp widened a shared syscall row")
    forged = json.loads(json.dumps(derived))
    forged["syscalls"][-1]["args"][0]["value"] = 0
    try:
        verify(forged)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted a widened S3 BPF command set")


def main() -> None:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.self_test:
        if args.output is not None:
            parser.error("--self-test accepts no output")
        self_test()
        return
    if args.output is None:
        parser.error("--source requires --output")
    write_profile(args.source, args.output)


if __name__ == "__main__":
    main()
