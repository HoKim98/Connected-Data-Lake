#!/usr/bin/env python3
"""Create and verify symmetric node0 CPU pools for paired S3 paper shards."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import stat


def expand_cpu_list(value: str) -> set[int]:
    cpus: set[int] = set()
    if not value or value.strip() != value:
        raise ValueError("noncanonical CPU list")
    for part in value.split(","):
        match = re.fullmatch(r"(0|[1-9][0-9]*)(?:-(0|[1-9][0-9]*))?", part)
        if match is None:
            raise ValueError("noncanonical CPU list")
        first = int(match.group(1))
        last = first if match.group(2) is None else int(match.group(2))
        if first > last or any(cpu in cpus for cpu in range(first, last + 1)):
            raise ValueError("overlapping CPU list")
        cpus.update(range(first, last + 1))
    return cpus


def canonical_cpu_set(cpus: set[int]) -> str:
    if not cpus:
        raise ValueError("empty CPU set")
    return ",".join(str(cpu) for cpu in sorted(cpus))


def physical_cores() -> list[set[int]]:
    allowed = set(os.sched_getaffinity(0))
    node = Path("/sys/devices/system/node/node0/cpulist")
    if not node.is_file():
        raise ValueError("node0 CPU inventory is unavailable")
    eligible = allowed & expand_cpu_list(node.read_text(encoding="ascii").strip())
    cores: dict[tuple[int, int], set[int]] = {}
    for cpu in sorted(eligible):
        topology = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        package = int((topology / "physical_package_id").read_text(encoding="ascii"))
        core = int((topology / "core_id").read_text(encoding="ascii"))
        siblings = expand_cpu_list(
            (topology / "thread_siblings_list").read_text(encoding="ascii").strip()
        ) & eligible
        if cpu not in siblings or not siblings:
            raise ValueError("incomplete physical-core sibling inventory")
        key = (package, core)
        previous = cores.setdefault(key, siblings)
        if previous != siblings:
            raise ValueError("inconsistent physical-core sibling inventory")
    return [cores[key] for key in sorted(cores)]


def engine_pools() -> tuple[set[int], set[int]]:
    """Split every eligible node0 SMT core between the paired engines."""
    cores = physical_cores()
    if not cores:
        raise ValueError("node0 has no eligible physical core")
    if any(len(core) < 2 for core in cores):
        raise ValueError("paired S3 execution requires two eligible SMT threads per node0 core")
    wasmtime = {sorted(core)[0] for core in cores}
    polyasm = {sorted(core)[1] for core in cores}
    if not wasmtime or len(wasmtime) != len(polyasm) or wasmtime & polyasm:
        raise ValueError("paired S3 engine pools are not symmetric and disjoint")
    return wasmtime, polyasm


def parse_map(payload: str, workers: int) -> list[set[int]]:
    rows = payload.splitlines()
    if len(rows) != workers:
        raise ValueError(f"CPU map has {len(rows)} rows, expected {workers}")
    mapped: list[set[int]] = []
    for expected, row in enumerate(rows):
        fields = row.split("\t")
        if len(fields) != 2 or fields[0] != str(expected):
            raise ValueError("CPU map worker identity is noncanonical")
        cpus = expand_cpu_list(fields[1])
        if fields[1] != canonical_cpu_set(cpus):
            raise ValueError("CPU map has a noncanonical logical CPU pool")
        mapped.append(cpus)
    return mapped


def verify_pool_rows(mapped: list[set[int]], workers: int) -> tuple[set[int], set[int]]:
    if workers != 56 or len(mapped) != workers:
        raise ValueError("paired S3 CPU map must describe exactly 56 workers")
    midpoint = workers // 2
    wasmtime = mapped[0]
    polyasm = mapped[midpoint]
    if (
        not wasmtime
        or not polyasm
        or wasmtime & polyasm
        or any(pool != wasmtime for pool in mapped[:midpoint])
        or any(pool != polyasm for pool in mapped[midpoint:])
    ):
        raise ValueError("CPU map does not contain two disjoint 28-worker engine pools")
    return wasmtime, polyasm


def verify_map(path: Path, workers: int) -> list[set[int]]:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError("CPU map is not a single-link regular file")
    mapped = parse_map(path.read_text(encoding="ascii"), workers)
    actual = verify_pool_rows(mapped, workers)
    expected = engine_pools()
    if actual != expected:
        raise ValueError("CPU map differs from this host's symmetric node0 SMT pools")
    return mapped


def self_test() -> None:
    expected = [{0, 4}, {1, 5}]
    assert parse_map("0\t0,4\n1\t1,5\n", 2) == expected
    valid = "".join(
        f"{worker}\t{canonical_cpu_set({0, 1} if worker < 28 else {4, 5})}\n"
        for worker in range(56)
    )
    assert verify_pool_rows(parse_map(valid, 56), 56) == ({0, 1}, {4, 5})
    for forged in (
        "0\t0,4\n",
        "1\t0,4\n0\t1,5\n",
        "0\t04\n1\t1,5\n",
        "0\t0,4\n1\t1,5\n2\t2,6\n",
    ):
        try:
            parse_map(forged, 2)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted forged CPU map: {forged!r}")
    for forged in (
        valid.replace("27\t0,1", "27\t0,2"),
        valid.replace("28\t4,5", "28\t0,1"),
    ):
        try:
            verify_pool_rows(parse_map(forged, 56), 56)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted forged paired engine pools")


def main() -> None:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", type=Path)
    mode.add_argument("--verify", type=Path)
    mode.add_argument("--compare", nargs=2, metavar=("EXPECTED", "OBSERVED"))
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--workers", type=int, default=56)
    args = parser.parse_args()
    if args.workers <= 0:
        parser.error("--workers must be positive")
    if args.self_test:
        self_test()
        return
    if args.compare is not None:
        if expand_cpu_list(args.compare[0]) != expand_cpu_list(args.compare[1]):
            raise SystemExit("S3 paper timed process escaped its engine CPU pool")
        return
    if args.write is not None:
        if args.workers != 56:
            raise SystemExit("paired S3 execution requires exactly 56 worker identities")
        wasmtime, polyasm = engine_pools()
        if args.write.exists() or args.write.is_symlink():
            raise SystemExit("refusing to replace an existing CPU map")
        args.write.write_text(
            "".join(
                f"{worker}\t{canonical_cpu_set(wasmtime if worker < 28 else polyasm)}\n"
                for worker in range(args.workers)
            ),
            encoding="ascii",
        )
        verify_map(args.write, args.workers)
        return
    verify_map(args.verify, args.workers)


if __name__ == "__main__":
    main()
