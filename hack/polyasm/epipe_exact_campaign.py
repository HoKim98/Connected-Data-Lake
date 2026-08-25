#!/usr/bin/env python3
"""Protected-contract functional replay plus fresh-current ePipe measurements.

This validator-owned program deliberately does not invoke Cargo, Git, either
protected campaign driver, or a shell. It reads protected contracts and
drivers as immutable semantic authorities, replays their fixed schedules,
invokes the producer and transport controls directly, and replaces only the
guest consumer with the harness-free PolyASM adapter. Measurements describe
the fresh current environment; they do not assert historical toolchain,
manager, kernel, or performance identity.
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import ctypes.util
import hashlib
import json
import math
import mmap
import os
import re
import signal
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable, Mapping, Sequence


MASK64 = (1 << 64) - 1
ARMS = ("guest", "host", "window", "pipe", "tcp")
FOLDS = ("fnv", "crc32c")
PRIMARY_CONTRACT = Path("contrib/cxl-experiments/config/epipe-primary-tpds-v4.conf")
AUXILIARY_CONTRACT = Path("contrib/cxl-experiments/config/epipe-auxiliary-tpds-v15.conf")
PRIMARY_SOURCE = Path("contrib/cxl-experiments/src/bin/epipe_primary_campaign.rs")
CAPABILITY_SOURCE = Path("contrib/cxl-experiments/src/bin/epipe_capability_campaign.rs")
AUXILIARY_SOURCE = Path("contrib/cxl-experiments/src/bin/epipe_auxiliary_campaign.rs")
PROTECTED_SHA256 = {
    str(PRIMARY_CONTRACT): "8db7010746ce13230b5e0f80f21fd50e56099b9af4bf49bcf3371a812ffe7fd4",
    str(AUXILIARY_CONTRACT): "822ff9195b5e88e752e7bd98c95a0cc396ba57fd63ad2a6b065ea5605f9e1ab3",
    str(PRIMARY_SOURCE): "7042bd172f757ddc1b14ee3d48c1e4f0902044bcdf5d63b403ef5ed1cb4e9206",
    str(CAPABILITY_SOURCE): "1c0e7bedfae14dba17c4b275376e3d47f61c9c2c1aa5970c0ae35957bf532302",
    str(AUXILIARY_SOURCE): "380c0a61ac796b4ede5aa351cda60fd7e1fa6d3b070dde22f7b5a0c8e35726a2",
}

PRIMARY_EXPECTED = {
    "contract": "epipe-primary-tpds-v4",
    "stream_bytes": "1073741824",
    "region_bytes": "16777216",
    "chunk_bytes": "65536",
    "credits": "16",
    "ring_capacity": "16",
    "pool_min_chunks": "16",
    "window_slots": "16",
    "blocks": "12",
    "repetitions": "5",
    "warmups": "1",
    "schedule_seeds": "9127,9073613512604113425",
    "input_seeds": "11400714819323198485,460495345468891366",
    "placements": "adjacent,fabric",
    "capability": "23",
    "arm_timeout_ms": "300000",
    "peer_timeout_ms": "30000",
    "timing_authority": "dynstat",
    "timing_clock": "CLOCK_MONOTONIC_RAW",
    "timing_boundary": "prepared-before-first-peer-spawn-through-declared-peer-completion",
    "tcp_listener_preparation": "parent-bound-inherited-fd-before-timing",
    "tcp_readiness": "kernel-listening-before-timing-no-polling",
    "poll_ms": "5",
    "kill_grace_ms": "5000",
}

AUXILIARY_EXPECTED = {
    "contract": "epipe-auxiliary-tpds-v15",
    "phases": "profile,futex,size,geometry",
    "profile_streams": "1048576,67108864,1073741824",
    "profile_folds": "fnv,crc32c",
    "profile_blocks": "2",
    "profile_seed": "2501",
    "profile_max_rss_slope": "0.100000000",
    "profile_max_largest_rss_ratio": "0.100000000",
    "profile_max_cgroup_slope": "0.100000000",
    "profile_max_largest_cgroup_ratio": "0.100000000",
    "profile_memory_sample_interval_ms": "2",
    "profile_cgroup_cleanup_timeout_ms": "1000",
    "profile_cgroup_metric": "aggregate-cgroup-accounted-memory-hwm",
    "profile_cgroup_scope_slice": "app.slice",
    "profile_cgroup_pids_peak": "required",
    "profile_cgroup_membership": "direct-cgroup-procs-equals-bracketed-live-pgid-pid-start-ticks",
    "profile_cgroup_lifecycle": "completion-post-completion-snapshot-release-removal",
    "profile_cgroup_memory_events": "zero",
    "profile_cgroup_swap_peak_events": "zero",
    "profile_input_preparation": "sha256-and-both-fold-full-read-before-scope",
    "profile_input_residency_claim": "supervisor-pinned-same-inode-all-pages-resident-before-and-after",
    "futex_stream_bytes": "268435456",
    "futex_fold": "crc32c",
    "size_streams": "1048576,16777216,67108864,268435456,1073741824",
    "size_blocks": "12",
    "size_crossover_lower_bytes": "1048576",
    "size_crossover_upper_bytes": "1073741824",
    "size_crossover_max_holm_p": "0.050000000",
    "size_controls": "pipe,tcp",
    "size_max_stream_bytes": "1073741824",
    "size_max_host_abs_log_ratio": "0.020000000",
    "size_max_guest_host_slope_ns_per_byte": "0.050000000",
    "geometry_stream_bytes": "268435456",
    "geometry_chunks": "16384,65536,262144",
    "geometry_capacities": "4,16,64",
    "geometry_blocks": "2",
    "geometry_fair_envelope_bytes": "1073741824",
    "geometry_direction_scope_chunk_bytes": "65536",
    "geometry_outside_envelope": "fair",
    "geometry_excluded_diagnostic_cells": "none",
    "primary_rotations": "5",
    "primary_warmups": "1",
    "region_bytes": "67108864",
    "chunk_bytes": "65536",
    "capacity": "16",
    "capability": "25",
    "peer_timeout_ms": "30000",
    "cpus": "10,11",
    "arm_timeout_seconds": "300",
    "campaign_timeout_seconds": "1740",
    "readiness_timeout_ms": "10000",
    "profile_memory_control_bytes": "33554432",
    "profile_memory_control_hold_ms": "250",
    "profile_memory_control_min_delta_ratio": "0.750000000",
    "profile_memory_control_min_split_members": "3",
    "profile_landlock_min_abi": "1",
    "profile_landlock_handled_access": "write-file",
    "sweep_seed": "2525",
    "payload_seed": "9495",
}

PRIMARY_HEADER = (
    "cell", "placement", "base_cpus", "producer_cpus", "consumer_cpus", "schedule_seed", "input_seed", "session", "trial",
    "warmup", "payload_sha256", "fold", "rotation", "position", "arm", "start_ns", "stop_ns",
    "elapsed_ns", "bytes", "status", "rc", "outer_trial", "signal", "oracle",
    "expected_fold", "buffer_requested_bytes", "buffer_effective_bytes", "log",
    "run_tag",
)

PRIMARY_FOLDS = {
    11400714819323198485: {"fnv": 0xB8407E8838A6FE59, "crc32c": 0xB2DF31B3},
    460495345468891366: {"fnv": 0xBB024CF6447BAF44, "crc32c": 0x7467BE01},
}
CAPABILITY_CRC32C = 0x86AE6A8B


class CampaignError(RuntimeError):
    pass


SCALAR_ENGINE_ORDERS = {
    "wasmtime-first": ("wasmtime", "polyasm"),
    "polyasm-first": ("polyasm", "wasmtime"),
}
SCALAR_TIMING_AUTHORITY = "dynstat"
SCALAR_TIMING_CLOCK = "CLOCK_MONOTONIC_RAW"
SCALAR_TIMING_BOUNDARY = (
    "prepared-before-consumer-invoke-through-declared-consumer-completion"
)
SCALAR_TIMED_BODY = "consumer-invoke-completion-terminal-identity"


def scalar_pair_id(pattern: str, campaign: str, phase: str, trial: int) -> str:
    if (
        pattern not in ("affine", "splitmix")
        or campaign not in SCALAR_ENGINE_ORDERS
        or phase not in ("warmup", "measured")
        or trial < 1
    ):
        raise CampaignError(
            f"invalid scalar ePipe pair identity: "
            f"{(pattern, campaign, phase, trial)!r}"
        )
    return f"scalar-v1/{pattern}/{campaign}/{phase}/{trial}"


def require_scalar_single_link(path: Path | str, label: str) -> Path:
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise CampaignError(f"{label} is not a single-link regular file: {path}")
    return path


def _scalar_u64(value: object, label: str) -> int:
    text = str(value)
    if not text.isdecimal() or str(int(text)) != text or not 0 < int(text) <= MASK64:
        raise CampaignError(f"{label} is not a canonical nonzero u64: {text!r}")
    return int(text)


def validate_scalar_pairs(
    rows: Sequence[Mapping[str, object]], expected_cpu: int
) -> dict[tuple[str, str, str, int], tuple[int, int, int]]:
    """Validate request-paired scalar rows and return delta/ratio authorities."""
    pairs: dict[str, list[Mapping[str, object]]] = {}
    identities: dict[str, tuple[str, str, str, int]] = {}
    row_keys: set[tuple[str, str, str, int, int]] = set()
    intervals: list[tuple[int, int]] = []
    for row in rows:
        pattern = str(row["pattern"])
        campaign = str(row["campaign"])
        phase = str(row["phase"])
        trial = _scalar_u64(row["trial"], "scalar trial")
        position = _scalar_u64(row["position"], "scalar position")
        context = (pattern, campaign, phase, trial)
        row_key = (*context, position)
        if row_key in row_keys:
            raise CampaignError(f"duplicate scalar ePipe pair row: {row_key!r}")
        row_keys.add(row_key)
        identity = str(row["pair_id"])
        if identity != scalar_pair_id(*context):
            raise CampaignError(f"scalar ePipe pair identity changed: {identity!r}")
        if identity in identities and identities[identity] != context:
            raise CampaignError(f"reused scalar ePipe pair identity: {identity!r}")
        identities[identity] = context
        pairs.setdefault(identity, []).append(row)
        start = _scalar_u64(row["start_ns"], "scalar start_ns")
        stop = _scalar_u64(row["stop_ns"], "scalar stop_ns")
        elapsed = _scalar_u64(row["elapsed_ns"], "scalar elapsed_ns")
        if stop <= start or stop - start != elapsed:
            raise CampaignError("scalar ePipe dynstat arithmetic changed")
        intervals.append((start, stop))
    if len(identities) != len(pairs):
        raise CampaignError("scalar ePipe pair identity is not one-to-one")
    if len(set(intervals)) != len(intervals) or any(
        left[1] > right[0] for left, right in zip(intervals, intervals[1:])
    ):
        raise CampaignError("scalar ePipe raw timing intervals repeat or overlap")

    results = {}
    shared_fields = (
        "pattern", "campaign", "phase", "trial", "warmups", "samples",
        "payload_bytes", "payload_sha256", "fold", "fold_value",
        "region_bytes", "chunk_bytes", "ring_capacity", "pool_min_chunks",
        "timeout_ms", "capability", "pair_id", "benchmark_cpu",
        "timing_authority", "timer_clock", "timing_boundary", "timed_body",
    )
    for identity, pair in pairs.items():
        if len(pair) != 2:
            raise CampaignError(
                f"scalar ePipe pair {identity!r} has {len(pair)} rows, expected two"
            )
        ordered = sorted(pair, key=lambda row: _scalar_u64(row["position"], "position"))
        context = identities[identity]
        expected_order = SCALAR_ENGINE_ORDERS[context[1]]
        if tuple(_scalar_u64(row["position"], "position") for row in ordered) != (1, 2):
            raise CampaignError(f"scalar ePipe pair positions changed: {identity!r}")
        if tuple(str(row["engine"]) for row in ordered) != expected_order:
            raise CampaignError(f"scalar ePipe pair engine order changed: {identity!r}")
        if ordered[0]["stop_ns"] is None or (
            _scalar_u64(ordered[0]["stop_ns"], "stop_ns")
            > _scalar_u64(ordered[1]["start_ns"], "start_ns")
        ):
            raise CampaignError(f"scalar ePipe pair intervals overlap: {identity!r}")
        reference = ordered[0]
        if any(
            str(row[field]) != str(reference[field])
            for row in ordered[1:]
            for field in shared_fields
        ):
            raise CampaignError(f"scalar ePipe pair context differs: {identity!r}")
        for row in ordered:
            if (
                str(row["benchmark_cpu"]) != str(expected_cpu)
                or str(row["timing_authority"]) != SCALAR_TIMING_AUTHORITY
                or str(row["timer_clock"]) != SCALAR_TIMING_CLOCK
                or str(row["timing_boundary"]) != SCALAR_TIMING_BOUNDARY
                or str(row["timed_body"]) != SCALAR_TIMED_BODY
            ):
                raise CampaignError(f"scalar ePipe CPU/timer identity changed: {identity!r}")
        by_engine = {str(row["engine"]): row for row in ordered}
        if context[2] == "warmup":
            if any(
                str(row[field])
                for row in ordered
                for field in (
                    "pair_delta_ns", "pair_ratio_numerator",
                    "pair_ratio_denominator", "median_ns",
                    "paired_delta_median_ns", "median_ratio_numerator",
                    "median_ratio_denominator",
                )
            ):
                raise CampaignError(f"scalar ePipe warmup carries metrics: {identity!r}")
            continue
        wasmtime = _scalar_u64(by_engine["wasmtime"]["elapsed_ns"], "wasmtime elapsed")
        polyasm = _scalar_u64(by_engine["polyasm"]["elapsed_ns"], "polyasm elapsed")
        delta = wasmtime - polyasm
        expected = (str(delta), str(polyasm), str(wasmtime))
        for row in ordered:
            observed = tuple(
                str(row[field])
                for field in (
                    "pair_delta_ns", "pair_ratio_numerator", "pair_ratio_denominator"
                )
            )
            if observed != expected:
                raise CampaignError(
                    f"scalar ePipe raw pair metrics changed: {observed!r} != {expected!r}"
                )
        results[context] = (delta, polyasm, wasmtime)
    return results


SUPERVISION_CONTRACT: tuple[float, float] | None = None
ADOPTED_DESCENDANT_IDENTITIES: set[tuple[int, int]] = set()


class SplitMix64:
    def __init__(self, seed: int):
        self.state = seed & MASK64

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
        return (value ^ (value >> 31)) & MASK64

    def index_primary(self, upper: int) -> int:
        zone = MASK64 - MASK64 % upper
        while True:
            value = self.next()
            if value < zone:
                return value % upper

    def index_auxiliary(self, upper: int) -> int:
        threshold = ((-upper) & MASK64) % upper
        while True:
            value = self.next()
            if value >= threshold:
                return value % upper

    def shuffle_primary(self, values: list[object]) -> None:
        for index in range(len(values) - 1, 0, -1):
            other = self.index_primary(index + 1)
            values[index], values[other] = values[other], values[index]

    def shuffle_auxiliary(self, values: list[object]) -> None:
        for index in range(len(values) - 1, 0, -1):
            other = self.index_auxiliary(index + 1)
            values[index], values[other] = values[other], values[index]


@dataclass(frozen=True)
class Schedule:
    block: int
    outer: int
    warmup: bool
    trial: int
    fold: str
    rotation: int
    order: tuple[str, ...]


@dataclass(frozen=True)
class PlacementCpus:
    base: tuple[int, ...]
    producer: tuple[int, ...]
    consumer: tuple[int, ...]


class PinnedPayload:
    def __init__(self, path: Path, expected_sha: str, expected_folds: Mapping[str, int], expected_bytes: int):
        self.path = path
        self.expected_sha = expected_sha
        self.expected_folds = dict(expected_folds)
        self.expected_bytes = expected_bytes
        self.stream = path.open("r+b", buffering=0)
        self.vmlck_before = process_vmlck_bytes()
        self.identity = (os.fstat(self.stream.fileno()).st_dev, os.fstat(self.stream.fileno()).st_ino, os.fstat(self.stream.fileno()).st_size)
        if self.identity[2] != expected_bytes or self.identity != (path.stat().st_dev, path.stat().st_ino, path.stat().st_size):
            fail("profile payload path/fd identity differs before pinning")
        self.mapping = mmap.mmap(self.stream.fileno(), expected_bytes, access=mmap.ACCESS_WRITE)
        page = os.sysconf("SC_PAGE_SIZE")
        for offset in range(0, expected_bytes, page):
            self.mapping[offset]
        self.address = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.mlock(ctypes.c_void_p(self.address), ctypes.c_size_t(expected_bytes)) != 0:
            error = ctypes.get_errno()
            fail(f"mlock profile payload failed closed: errno={error}")
        self.vmlck_pinned = process_vmlck_bytes()
        if self.vmlck_pinned < self.vmlck_before + expected_bytes:
            fail(f"VmLck did not cover pinned profile payload: before={self.vmlck_before} pinned={self.vmlck_pinned} expected={expected_bytes}")
        pages = (expected_bytes + page - 1) // page
        vector = (ctypes.c_ubyte * pages)()
        if libc.mincore(ctypes.c_void_p(self.address), ctypes.c_size_t(expected_bytes), vector) != 0 or any(value & 1 == 0 for value in vector):
            fail("profile payload is not fully resident after mlock")
        self.page_size = page
        self.pages = pages

    def finish(self) -> dict[str, object]:
        require_payload_oracle(self.path, self.expected_sha, self.expected_folds, self.expected_bytes)
        current = self.path.stat()
        stable = self.identity == (current.st_dev, current.st_ino, current.st_size) == (os.fstat(self.stream.fileno()).st_dev, os.fstat(self.stream.fileno()).st_ino, os.fstat(self.stream.fileno()).st_size)
        libc = ctypes.CDLL(None, use_errno=True)
        vector = (ctypes.c_ubyte * self.pages)()
        resident = libc.mincore(ctypes.c_void_p(self.address), ctypes.c_size_t(self.expected_bytes), vector) == 0 and all(value & 1 for value in vector)
        unlocked = libc.munlock(ctypes.c_void_p(self.address), ctypes.c_size_t(self.expected_bytes)) == 0
        del self.address
        self.mapping.close()
        self.stream.close()
        vmlck_after = process_vmlck_bytes()
        restored = vmlck_after == self.vmlck_before
        if not stable or not resident or not unlocked or not restored:
            fail(f"profile pinned payload finish failed: identity={stable} resident={resident} unlocked={unlocked} VmLck={self.vmlck_before}/{self.vmlck_pinned}/{vmlck_after}")
        return {"device": self.identity[0], "inode": self.identity[1], "length_bytes": self.identity[2], "page_size_bytes": self.page_size, "page_count": self.pages, "resident_before": self.pages, "resident_after": self.pages, "identity_stable": 1, "payload_stable": 1, "vmlck_baseline_bytes": self.vmlck_before, "vmlck_pinned_bytes": self.vmlck_pinned, "vmlck_restored_bytes": vmlck_after, "mlock_succeeded": 1, "munlock_succeeded": 1, "vmlck_restored": 1}


def process_vmlck_bytes() -> int:
    text = Path("/proc/self/status").read_text(encoding="ascii")
    match = re.search(r"^VmLck:\s+([0-9]+) kB$", text, re.MULTILINE)
    if not match:
        fail("/proc/self/status lacks canonical VmLck")
    return int(match.group(1)) * 1024


def raw_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)


@dataclass(frozen=True)
class DynstatTiming:
    start_ns: int
    stop_ns: int
    elapsed_ns: int


class DynstatTrial:
    def __init__(self, args: argparse.Namespace, label: str):
        source = regular_file(args.repo / "crates/dynstat/src/lib.rs")
        source_sha256 = sha256_file(source)
        token = hashlib.sha256(
            f"polyasm-epipe-dynstat-v1\n{os.getpid()}\n{time.time_ns()}\n{label}\n".encode()
        ).hexdigest()
        environment = child_environment(
            {
                "POLYASM_EPIPE_EXACT_MODE": "dynstat-clock",
                "POLYASM_EPIPE_DYNSTAT_SOURCE": str(source),
                "POLYASM_EPIPE_DYNSTAT_SOURCE_SHA256": source_sha256,
                "POLYASM_EPIPE_DYNSTAT_TOKEN": token,
            }
        )
        self.label = label
        self.source = source
        self.source_sha256 = source_sha256
        self.token = token
        self.process = subprocess.Popen(
            [str(args.adapter)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=environment,
            preexec_fn=affinity(()),
        )
        if self.process.stdin is None or self.process.stdout is None or self.process.stderr is None:
            terminate(self.process)
            fail(f"{label} dynstat protocol pipes were not created")
        self.process.stdin.write(f"POLYASM_EPIPE_DYNSTAT_START v=1 token={token}\n")
        self.process.stdin.flush()
        ready = self.process.stdout.readline().rstrip("\n")
        expected = re.fullmatch(
            rf"POLYASM_EPIPE_DYNSTAT_READY v=1 token={token} schema=dynstat-trial-v1 "
            rf"clock=CLOCK_MONOTONIC_RAW resolution_ns=([1-9][0-9]*) "
            rf"source_sha256={source_sha256} terminal=ready",
            ready,
        )
        if expected is None or self.process.poll() is not None:
            terminate(self.process)
            fail(f"{label} dynstat readiness is noncanonical: {ready!r}")
        self.resolution_ns = int(expected.group(1))

    def stop(self) -> DynstatTiming:
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        assert self.process.stderr is not None
        self.process.stdin.write(
            f"POLYASM_EPIPE_DYNSTAT_STOP v=1 token={self.token}\n"
        )
        self.process.stdin.flush()
        self.process.stdin.close()
        result = self.process.stdout.readline().rstrip("\n")
        extra_stdout = self.process.stdout.read()
        stderr = self.process.stderr.read()
        rc = self.process.wait(timeout=supervision_grace())
        match = re.fullmatch(
            rf"POLYASM_EPIPE_DYNSTAT_RESULT v=1 token={self.token} "
            rf"schema=dynstat-trial-v1 clock=CLOCK_MONOTONIC_RAW "
            rf"start_ns=([0-9]+) stop_ns=([0-9]+) elapsed_ns=([0-9]+) "
            rf"source_sha256={self.source_sha256} terminal=success",
            result,
        )
        if rc != 0 or match is None or extra_stdout or stderr:
            fail(
                f"{self.label} dynstat result failed: rc={rc} result={result!r} "
                f"extra_stdout={extra_stdout!r} stderr={stderr!r}"
            )
        start_ns, stop_ns, elapsed_ns = map(int, match.groups())
        if stop_ns <= start_ns or stop_ns - start_ns != elapsed_ns:
            fail(f"{self.label} dynstat arithmetic is inconsistent")
        return DynstatTiming(start_ns, stop_ns, elapsed_ns)


def bounded_timeout(args: argparse.Namespace, requested: float) -> float:
    if requested <= 0:
        fail("supervised timeout boundary is nonpositive")
    deadline = getattr(args, "active_cell_deadline", None)
    if deadline is None:
        return requested
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        label = getattr(args, "active_cell_label", "unknown")
        fail(f"protected per-sweep-cell deadline expired: {label}")
    return min(requested, remaining)


@dataclass
class CellDeadlineEvidence:
    label: str
    timeout_seconds: float
    start_ns: int
    elapsed_ns: int = 0
    status: str = "running"


@contextmanager
def sweep_cell_deadline(
    args: argparse.Namespace, label: str, timeout_seconds: float
):
    if timeout_seconds <= 0 or not math.isfinite(timeout_seconds):
        fail("protected per-sweep-cell timeout is nonpositive or nonfinite")
    if getattr(args, "active_cell_deadline", None) is not None:
        fail("protected per-sweep-cell deadlines cannot be nested")
    evidence = CellDeadlineEvidence(label, timeout_seconds, raw_ns())
    args.active_cell_deadline = time.monotonic() + timeout_seconds
    args.active_cell_label = label
    try:
        yield evidence
        bounded_timeout(args, 1e-9)
        evidence.elapsed_ns = raw_ns() - evidence.start_ns
        evidence.status = "pass"
        args.cell_deadline_evidence.append(evidence)
    finally:
        del args.active_cell_deadline
        del args.active_cell_label


def require_active_cell_time(args: argparse.Namespace) -> None:
    if getattr(args, "active_cell_deadline", None) is not None:
        bounded_timeout(args, 1e-9)


@dataclass
class Completed:
    argv: tuple[str, ...]
    rc: int
    signal: int
    elapsed_ns: int
    stdout: str
    stderr: str
    peak_rss_kib: int = 0
    peak_cgroup_bytes: int = 0
    memory_samples: int = 0
    scope_max_members: int = 0
    start_ns: int = 0
    stop_ns: int = 0
    scope_removed_ms: int = 0
    scope_memory_events_zero: int = 0
    scope_swap_peak_bytes: int = 0
    scope_pids_peak: int = 0
    scope_exact_membership_samples: int = 0
    scope_member_identities: str = ""
    scope_landlock_restricted: int = 0
    scope_descendants_clean: int = 0


@dataclass(frozen=True)
class Terminal:
    role: str
    origin: str
    run_tag: int
    observed_bytes: int
    fold: str
    fold_value: int
    transport: str | None = None
    endpoint: str | None = None
    direction: str | None = None
    requested: int | None = None
    effective: int | None = None
    set_ok: bool | None = None
    nodelay: str | None = None
    artifact: str | None = None
    output_identity: str | None = None
    oracle_identity: str | None = None


def fail(message: str) -> None:
    raise CampaignError(message)


def parse_contract(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    if not text.endswith("\n") or "\r" in text:
        fail(f"contract is not canonical UTF-8/LF text: {path}")
    result: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        if line.count("=") != 1:
            fail(f"contract line {number} is not key=value: {path}")
        key, value = line.split("=", 1)
        if not key or not value or key in result:
            fail(f"empty/duplicate contract field {key!r}: {path}")
        result[key] = value
    return result


def require_contract(actual: Mapping[str, str], expected: Mapping[str, str], label: str) -> None:
    drift = {key: (value, actual.get(key)) for key, value in expected.items() if actual.get(key) != value}
    if drift:
        fail(f"{label} protected contract drift: {drift}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def regular_file(path: Path, executable: bool = False) -> Path:
    if path.is_symlink() or not path.is_file():
        fail(f"required regular non-symlink file is absent: {path}")
    resolved = path.resolve(strict=True)
    if executable and not os.access(resolved, os.X_OK):
        fail(f"required executable is not executable: {resolved}")
    return resolved


def freeze(paths: Iterable[Path]) -> dict[str, str]:
    return {str(path): sha256_file(path) for path in paths}


def check_frozen(initial: Mapping[str, str]) -> None:
    final = {path: sha256_file(Path(path)) for path in initial}
    if final != initial:
        fail(f"protected source/config changed during campaign: initial={initial} final={final}")


def functional_source_closure(repo: Path) -> dict[str, str]:
    root_document = tomllib.loads(
        regular_file(repo / "Cargo.toml").read_text(encoding="utf-8")
    )
    patched_dependencies = {}
    for name, dependency in root_document.get("patch", {}).get(
        "crates-io", {}
    ).items():
        if isinstance(dependency, dict) and "path" in dependency:
            patched_dependencies[name] = (
                repo / dependency["path"] / "Cargo.toml"
            ).resolve(strict=True)
    workspace_cache: dict[Path, dict[str, Path]] = {}

    def workspace_dependencies(manifest: Path) -> dict[str, Path]:
        for parent in (manifest.parent, *manifest.parent.parents):
            workspace_manifest = parent / "Cargo.toml"
            if not workspace_manifest.is_file():
                continue
            document = tomllib.loads(
                workspace_manifest.read_text(encoding="utf-8")
            )
            if "workspace" not in document:
                continue
            workspace_manifest = workspace_manifest.resolve(strict=True)
            if workspace_manifest not in workspace_cache:
                dependencies = {}
                for name, dependency in document["workspace"].get(
                    "dependencies", {}
                ).items():
                    if isinstance(dependency, dict) and "path" in dependency:
                        dependencies[name] = (
                            parent / dependency["path"] / "Cargo.toml"
                        ).resolve(strict=True)
                workspace_cache[workspace_manifest] = dependencies
            return workspace_cache[workspace_manifest]
        return {}

    manifests = [
        repo / "contrib/cxl-experiments/Cargo.toml",
        repo / "contrib/demo-cxl-guest-runner/Cargo.toml",
        repo / "contrib/demo-epipe-guest/Cargo.toml",
        repo / "contrib/polyasm-host/Cargo.toml",
        repo / "contrib/polyasm-runtime/Cargo.toml",
        repo / "contrib/polyasm-compiler/Cargo.toml",
        repo / "contrib/polyasm-format/Cargo.toml",
        repo / "crates/dynstat/Cargo.toml",
        repo / "crates/wasm-direct-core/Cargo.toml",
    ]
    queued = {path.resolve(strict=True) for path in manifests}
    files = {
        regular_file(repo / "Cargo.toml"),
        regular_file(repo / "Cargo.lock"),
        regular_file(repo / "contrib/polyasm-host/tests/epipe_exact_adapter.rs"),
        regular_file(repo / "contrib/polyasm-host/tests/support/epipe_adapter.rs"),
        regular_file(repo / "hack/polyasm/epipe_exact_campaign.py"),
    }
    adapter_module_root = (
        repo / "contrib/polyasm-host/tests/support/epipe_adapter"
    )
    expected_adapter_modules = (
        "clock.rs",
        "diagnostic.rs",
        "futex.rs",
        "guest.rs",
        "profile.rs",
        "qualification.rs",
    )
    observed_adapter_modules = tuple(
        sorted(path.name for path in adapter_module_root.glob("*.rs"))
    )
    if observed_adapter_modules != expected_adapter_modules:
        fail(
            "PolyASM ePipe adapter module inventory changed: "
            f"{observed_adapter_modules!r}"
        )
    files.update(
        regular_file(adapter_module_root / name)
        for name in expected_adapter_modules
    )
    while manifests:
        manifest = regular_file(manifests.pop())
        files.add(manifest)
        package = manifest.parent
        for path in sorted(package.glob("build.rs")):
            files.add(regular_file(path))
        for suffix in ("*.c", "*.isle", "*.lalrpop", "*.rs"):
            for path in sorted((package / "src").rglob(suffix)):
                files.add(regular_file(path))
        document = tomllib.loads(manifest.read_text(encoding="utf-8"))
        workspace = workspace_dependencies(manifest)
        tables = [
            document.get("dependencies", {}),
            document.get("dev-dependencies", {}),
            document.get("build-dependencies", {}),
        ]
        for target in document.get("target", {}).values():
            if isinstance(target, dict):
                tables.extend(
                    target.get(name, {})
                    for name in (
                        "dependencies",
                        "dev-dependencies",
                        "build-dependencies",
                    )
                )
        for table in tables:
            if not isinstance(table, dict):
                continue
            for name, dependency in table.items():
                candidate = None
                if isinstance(dependency, dict) and "path" in dependency:
                    candidate = (
                        package / dependency["path"] / "Cargo.toml"
                    ).resolve(strict=True)
                elif (
                    isinstance(dependency, dict)
                    and dependency.get("workspace") is True
                ):
                    candidate = workspace.get(name)
                package_name = (
                    dependency.get("package", name)
                    if isinstance(dependency, dict)
                    else name
                )
                if candidate is None:
                    candidate = patched_dependencies.get(package_name)
                if candidate is None:
                    continue
                if repo not in candidate.parents:
                    fail(
                        f"functional source dependency escaped repository: {candidate}"
                    )
                if candidate not in queued:
                    queued.add(candidate)
                    manifests.append(candidate)
    return freeze(sorted(files))


def process_provenance(pid: int, declared: Path) -> dict[str, object]:
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    marker = stat.rfind(") ")
    fields = stat[marker + 2 :].split()
    # A process that holds capabilities is not dumpable, so the kernel gives
    # only root a view of its `exe` and `maps`. Its own `cmdline` is always
    # readable and names the executable, whose bytes are then read from the
    # filesystem: the same file identity, taken without a ptrace-gated view of
    # another process. The source is recorded so the two are never conflated.
    try:
        executable = Path(f"/proc/{pid}/exe").resolve(strict=True)
        executable_source = "proc-exe"
    except PermissionError:
        executable = declared.resolve(strict=True)
        executable_source = "declared-cmdline-executable"
    executable = regular_file(executable, executable=True)
    libraries = {}
    try:
        maps = Path(f"/proc/{pid}/maps").read_text(encoding="ascii")
        mapped_file_scope = "complete"
    except PermissionError:
        maps = ""
        mapped_file_scope = "unreadable-non-dumpable-process"
    for line in maps.splitlines():
        fields_map = line.split()
        if len(fields_map) < 6 or not fields_map[-1].startswith("/"):
            continue
        path = Path(fields_map[-1])
        if path.is_file() and not path.is_symlink():
            libraries[str(path)] = sha256_file(path)
    return {
        "pid": pid,
        "start_ticks": int(fields[19]),
        "exe": str(executable),
        "exe_source": executable_source,
        "exe_sha256": sha256_file(executable),
        "mapped_file_scope": mapped_file_scope,
        "mapped_file_sha256": libraries,
    }


def systemd_user_manager() -> dict[str, object]:
    candidates = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            status = (entry / "status").read_text(encoding="ascii")
            uid = int(re.search(r"^Uid:\s+([0-9]+)", status, re.MULTILINE).group(1))
            command = (entry / "cmdline").read_bytes().split(b"\0")
            argv = [value for value in command if value]
            declared = Path(os.fsdecode(argv[0]))
        except (FileNotFoundError, PermissionError, AttributeError, IndexError, ValueError):
            continue
        if uid == os.getuid() and declared.name == "systemd" and b"--user" in argv:
            candidates.append(process_provenance(int(entry.name), declared))
    if len(candidates) != 1:
        fail(f"fresh environment lacks exactly one user systemd manager: {candidates!r}")
    return candidates[0]


def linked_libraries(path: Path) -> dict[str, str]:
    ldd = shutil.which("ldd")
    if ldd is None:
        fail("fresh environment lacks ldd for dependency provenance")
    completed = subprocess.run(
        [str(Path(ldd).resolve(strict=True)), str(path)],
        capture_output=True,
        text=True,
        check=False,
        env={
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.environ.get("PATH", ""),
        },
        preexec_fn=affinity(()),
    )
    combined = completed.stdout + "\n" + completed.stderr
    static = "statically linked" in combined or "not a dynamic executable" in combined
    if completed.returncode != 0 and not static:
        fail(
            f"ldd provenance failed for {path}: rc={completed.returncode} "
            f"stdout={completed.stdout!r} stderr={completed.stderr!r}"
        )
    libraries = {}
    for token in re.findall(r"(?:=>\s+)?(/[^\s]+)", completed.stdout):
        library = Path(token).resolve(strict=True)
        if library.is_symlink() or not library.is_file():
            fail(f"ldd dependency is not a regular resolved file: {library}")
        libraries[str(library)] = sha256_file(library)
    if not static and not libraries:
        fail(f"dynamic executable has no resolved ldd dependency: {path}")
    return {"static": str(int(static)), **libraries}


def executable_provenance(path: Path) -> dict[str, object]:
    path = regular_file(path.resolve(strict=True), executable=True)
    return {
        "path": str(path),
        "sha256": sha256_file(path),
        "libraries": linked_libraries(path),
    }


def tool_version(path: Path) -> str:
    completed = subprocess.run(
        [str(path), "--version"],
        capture_output=True,
        text=True,
        check=False,
        env={
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.environ.get("PATH", ""),
        },
        preexec_fn=affinity(()),
    )
    version = (completed.stdout + completed.stderr).strip()
    if completed.returncode != 0 or not version:
        fail(
            f"tool version provenance failed for {path}: "
            f"rc={completed.returncode} stdout={completed.stdout!r} "
            f"stderr={completed.stderr!r}"
        )
    return version


def current_mapped_libraries() -> dict[str, str]:
    libraries = {}
    for line in Path("/proc/self/maps").read_text(encoding="ascii").splitlines():
        fields = line.split()
        if len(fields) < 6 or not fields[-1].startswith("/"):
            continue
        path = Path(fields[-1]).resolve(strict=True)
        if path.is_file() and not path.is_symlink():
            libraries[str(path)] = sha256_file(path)
    if not any("libc.so" in Path(path).name for path in libraries):
        fail("fresh environment did not map a libc implementation")
    return libraries


def fresh_environment_provenance(args: argparse.Namespace) -> dict[str, object]:
    cpuinfo = Path("/proc/cpuinfo").read_bytes()
    meminfo = Path("/proc/meminfo").read_text(encoding="ascii")
    topology = {
        str(path): path.read_text(encoding="ascii")
        for path in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*/topology/*"))
        if path.is_file()
    }
    governors = {
        str(path): path.read_text(encoding="ascii")
        for path in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor"))
    }
    numa = {
        str(path): path.read_text(encoding="ascii")
        for path in sorted(Path("/sys/devices/system/node").glob("node[0-9]*/cpulist"))
    }
    systemctl = regular_file(args.systemd_run.parent / "systemctl", executable=True)
    executable_paths = (
        args.runner,
        args.adapter,
        args.foldpipe,
        args.foldwindow,
        args.strace,
        args.systemd_run,
        systemctl,
    )
    tools = {}
    for name in ("cargo", "rustc", "ldd"):
        value = shutil.which(name)
        if value is None:
            fail(f"fresh environment lacks {name} provenance")
        path = regular_file(Path(value).resolve(strict=True), executable=True)
        tools[name] = {
            "path": str(path),
            "sha256": sha256_file(path),
            "version": tool_version(path),
        }
    python = regular_file(Path(sys.executable).resolve(strict=True), executable=True)
    tools["python"] = {
        "path": str(python),
        "sha256": sha256_file(python),
        "version": sys.version,
    }
    return {
        "schema": "polyasm-epipe-fresh-environment-v1",
        "orchestrator_argv": args.invocation_argv,
        "environment_sha256": hashlib.sha256(
            b"\0".join(
                name + b"=" + value
                for name, value in sorted(os.environb.items())
            )
        ).hexdigest(),
        "child_environment": child_environment(),
        "kernel": tuple(os.uname()),
        "os_release_sha256": sha256_file(regular_file(Path("/etc/os-release").resolve(strict=True))),
        "microcodes": [value.decode("ascii") for value in sorted(set(re.findall(rb"^microcode\s*:\s*(.+)$", cpuinfo, re.MULTILINE)))],
        "topology": topology,
        "governors": governors,
        "mem_total": re.search(r"^MemTotal:\s+(.+)$", meminfo, re.MULTILINE).group(1),
        "numa": numa,
        "cgroup": Path("/proc/self/cgroup").read_text(encoding="ascii"),
        "systemd_user_manager": systemd_user_manager(),
        "systemd_client_sha256": sha256_file(systemctl),
        "systemd_run_sha256": sha256_file(args.systemd_run),
        "strace_sha256": sha256_file(args.strace),
        "dynstat_source_sha256": sha256_file(args.repo / "crates/dynstat/src/lib.rs"),
        "libc_lookup": ctypes.util.find_library("c"),
        "orchestrator_mapped_file_sha256": current_mapped_libraries(),
        "tools": tools,
        "executables": {
            str(path): executable_provenance(path)
            for path in executable_paths
        },
    }


def generate_payload(path: Path, size: int, seed: int) -> tuple[str, dict[str, int]]:
    rng = SplitMix64(seed)
    sha = hashlib.sha256()
    fnv = 0xCBF29CE484222325
    crc = 0xFFFFFFFF
    table = crc32c_table()
    remaining = size
    with path.open("xb") as output:
        while remaining:
            target = min(remaining, 1 << 20)
            body = bytearray()
            while len(body) < target:
                body.extend(rng.next().to_bytes(8, "little"))
            del body[target:]
            output.write(body)
            sha.update(body)
            for byte in body:
                fnv = ((fnv ^ byte) * 0x100000001B3) & MASK64
                crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
            remaining -= target
        output.flush()
        os.fsync(output.fileno())
    return sha.hexdigest(), {"fnv": fnv, "crc32c": crc & 0xFFFFFFFF}


def generate_auxiliary_payload(
    path: Path, size: int, declared_seed: int
) -> tuple[str, dict[str, int], int]:
    effective_seed = (declared_seed ^ size) & MASK64
    sha, folds = generate_payload(path, size, effective_seed)
    return sha, folds, effective_seed


def independent_payload_oracle(path: Path) -> tuple[str, dict[str, int], int]:
    sha = hashlib.sha256()
    fnv = 0xCBF29CE484222325
    crc = 0xFFFFFFFF
    table = crc32c_table()
    count = 0
    with path.open("rb", buffering=0) as stream:
        while body := stream.read(257 * 1024):
            count += len(body)
            sha.update(body)
            for byte in memoryview(body):
                fnv ^= byte
                fnv = (fnv * 0x100000001B3) & MASK64
                crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]
    return sha.hexdigest(), {"fnv": fnv, "crc32c": crc & 0xFFFFFFFF}, count


def require_payload_oracle(path: Path, expected_sha: str, expected_folds: Mapping[str, int], expected_bytes: int) -> None:
    sha, folds, count = independent_payload_oracle(path)
    if (sha, folds, count) != (expected_sha, dict(expected_folds), expected_bytes):
        fail(f"independent payload oracle differs for {path}: sha={sha} folds={folds} bytes={count}")


def freeze_payload(args: argparse.Namespace, path: Path, sha256: str) -> None:
    key = str(path)
    previous = args.payload_frozen.get(key)
    if previous is not None and previous != sha256:
        fail(
            f"payload identity changed between registrations: "
            f"{path} {previous} != {sha256}"
        )
    args.payload_frozen[key] = sha256


def crc32c_table() -> tuple[int, ...]:
    values = []
    for byte in range(256):
        value = byte
        for _ in range(8):
            value = (value >> 1) ^ (0x82F63B78 if value & 1 else 0)
        values.append(value & 0xFFFFFFFF)
    return tuple(values)


def primary_schedule(blocks: int, repetitions: int, warmups: int, seed: int) -> list[Schedule]:
    rng = SplitMix64(seed)
    rows: list[Schedule] = []
    for block in range(1, blocks + 1):
        per_fold: dict[str, tuple[tuple[str, ...], list[int]]] = {}
        for fold in FOLDS:
            order = list(ARMS)
            rng.shuffle_primary(order)
            rotations = [rng.index_primary(len(ARMS)) for _ in range(warmups)]
            for _ in range(repetitions // len(ARMS)):
                rotations.extend(range(len(ARMS)))
            measured = rotations[warmups:]
            rng.shuffle_primary(measured)
            rotations[warmups:] = measured
            per_fold[fold] = (tuple(order), rotations)
        for outer in range(1, warmups + repetitions + 1):
            for fold in FOLDS:
                order, rotations = per_fold[fold]
                rows.append(Schedule(block, outer, outer <= warmups, outer if outer <= warmups else outer - warmups, fold, rotations[outer - 1], order))
    return rows


def derive_run_tag(seed: int, payload_sha256: str, label: str) -> int:
    material = f"epipe-primary-v1\nseed={seed}\ninput={payload_sha256}\nlabel={label}\n".encode()
    value = int(hashlib.sha256(material).hexdigest()[:16], 16)
    return value or 1


BASE_TERMINAL = re.compile(
    r"^EPIPE_TERMINAL v=1 role=(producer|consumer) origin=(host|guest) "
    r"run_tag=([1-9][0-9]*) observed_bytes=([0-9]+) fold=(fnv|crc32c) "
    r"fold_value=([0-9]+) terminal=success$"
)
TRANSPORT_TERMINAL = re.compile(
    r"^EPIPE_TERMINAL v=1 role=(stamp|verify|producer|consumer) origin=(pipe|tcp|window) "
    r"run_tag=([1-9][0-9]*) observed_bytes=([0-9]+) fold=(fnv|crc32c) "
    r"fold_value=([0-9]+) terminal=success transport=(pipe|tcp|window) "
    r"endpoint=([^ ]+) direction=(send|receive) requested=([0-9]+) effective=([0-9]+) "
    r"set_ok=(true|false) nodelay=(true|false|na)$"
)
POLYASM_TERMINAL = re.compile(
    r"^POLYASM_EPIPE_TERMINAL v=5 work_id=(?P<work_id>[0-9]+) "
    r"artifact=(?P<artifact>[0-9a-f]{64}) "
    r"output_identity=(?P<output_identity>u64:[0-9a-f]{64}) "
    r"oracle_identity=(?P<oracle_identity>u64:[0-9a-f]{64}) "
    r"role=consumer origin=guest "
    r"run_tag=(?P<run_tag>[1-9][0-9]*) observed_bytes=(?P<observed_bytes>[0-9]+) "
    r"fold=(?P<fold>fnv|crc32c) fold_value=(?P<fold_value>[0-9]+) "
    r"capability=(?P<capability>[0-9]+) region_bytes=(?P<region_bytes>[0-9]+) "
    r"chunk_bytes=(?P<chunk_bytes>[0-9]+) ring_capacity=(?P<ring_capacity>[0-9]+) "
    r"pool_min_chunks=(?P<pool_min_chunks>[0-9]+) timeout_ms=(?P<timeout_ms>[0-9]+) "
    r"hybrid=true plan_optimal=true integrity=verified preparations=(?P<preparations>[1-9][0-9]*) "
    r"executions=(?P<executions>[1-9][0-9]*) "
    r"candidate_ebpf_kernel_retained=(?P<candidate_ebpf_kernel_retained>[1-9][0-9]*) "
    r"candidate_ebpf_kernel_ready=(?P<candidate_ebpf_kernel_ready>[0-9]+) "
    r"candidate_ebpf_kernel_prepare_rejected=(?P<candidate_ebpf_kernel_prepare_rejected>[0-9]+) "
    r"candidate_ebpf_user_retained=(?P<candidate_ebpf_user_retained>[1-9][0-9]*) "
    r"candidate_ebpf_user_ready=(?P<candidate_ebpf_user_ready>[1-9][0-9]*) "
    r"candidate_verilog_emulator_retained=(?P<candidate_verilog_emulator_retained>[1-9][0-9]*) "
    r"candidate_verilog_emulator_ready=(?P<candidate_verilog_emulator_ready>[1-9][0-9]*) "
    r"candidate_wasm_retained=(?P<candidate_wasm_retained>[1-9][0-9]*) "
    r"candidate_wasm_internal=(?P<candidate_wasm_internal>[1-9][0-9]*) "
    r"ebpf_prepared=(?P<ebpf_prepared>[0-9]+) ebpf_attempted=(?P<ebpf_attempted>[0-9]+) "
    r"ebpf_completed=(?P<ebpf_completed>[0-9]+) "
    r"ebpf_kernel_completed=(?P<ebpf_kernel_completed>[0-9]+) "
    r"ebpf_user_completed=(?P<ebpf_user_completed>[0-9]+) "
    r"verilog_emulator_prepared=(?P<verilog_emulator_prepared>[0-9]+) "
    r"verilog_emulator_attempted=(?P<verilog_emulator_attempted>[0-9]+) "
    r"verilog_emulator_completed=(?P<verilog_emulator_completed>[0-9]+) "
    r"wasm_prepared=(?P<wasm_prepared>[0-9]+) wasm_attempted=(?P<wasm_attempted>[0-9]+) "
    r"wasm_completed=(?P<wasm_completed>[0-9]+) terminal=success$"
)
LANE_QUALIFICATION = re.compile(
    r"^POLYASM_EPIPE_LANE_QUALIFICATION v=1 lane=(?P<lane>ebpf-kernel|ebpf-user|verilog-emulator|wasm) "
    r"environment=synthetic-isolated-optimal challenge=(?P<challenge>[0-9]+) output=(?P<output>[0-9]+) "
    r"plan_optimal=true integrity=verified selected_prepared=(?P<prepared>[1-9][0-9]*) "
    r"selected_executed=(?P<executed>[1-9][0-9]*) selected_completed=(?P<completed>[1-9][0-9]*) "
    r"scope=(?P<scope>linux-kernel|user-space|device) device=(?P<device>[^ ]+) "
    r"backend=(?P<backend>[^ ]+) terminal=success$"
)


def module_digest(data: bytes) -> str:
    mask = (1 << 64) - 1
    lanes = [0xcbf29ce484222325, 0x84222325cbf29ce4,
             0x9e3779b97f4a7c15, 0x517cc1b727220a95]
    for index, byte in enumerate(data):
        for lane in range(4):
            lanes[lane] ^= byte | (((index + lane) & mask) << 8)
            lanes[lane] &= mask
            lanes[lane] = (lanes[lane] * (0x100000001b3 + (lane << 1))) & mask
            shift = 17 + lane
            lanes[lane] ^= ((lanes[lane] >> shift)
                            | (lanes[lane] << (64 - shift))) & mask
    for lane in range(4):
        shift = 11 + lane
        length = len(data)
        lanes[lane] ^= ((length << shift) | (length >> (64 - shift))) & mask
    return "".join(f"{value:016x}" for value in lanes)


def work_output_u64(value: int) -> str:
    data = b"polyasm-output-v1:u64" + value.to_bytes(8, "little")
    return "u64:" + module_digest(data)


def terminals(text: str) -> list[Terminal]:
    found: list[Terminal] = []
    for line in text.splitlines():
        if match := BASE_TERMINAL.fullmatch(line):
            role, origin, tag, count, fold, value = match.groups()
            found.append(Terminal(role, origin, int(tag), int(count), fold, int(value)))
        elif match := TRANSPORT_TERMINAL.fullmatch(line):
            role, origin, tag, count, fold, value, transport, endpoint, direction, requested, effective, set_ok, nodelay = match.groups()
            found.append(Terminal(role, origin, int(tag), int(count), fold, int(value), transport, endpoint, direction, int(requested), int(effective), set_ok == "true", nodelay))
        elif match := POLYASM_TERMINAL.fullmatch(line):
            values = match.groupdict()
            numbers = {
                key: int(value)
                for key, value in values.items()
                if key not in (
                    "artifact", "fold", "oracle_identity", "output_identity"
                )
            }
            if (
                values["output_identity"] != values["oracle_identity"]
                or values["output_identity"]
                != work_output_u64(numbers["fold_value"])
                or numbers["candidate_ebpf_kernel_ready"]
                + numbers["candidate_ebpf_kernel_prepare_rejected"]
                != numbers["candidate_ebpf_kernel_retained"]
                or numbers["candidate_ebpf_user_ready"]
                != numbers["candidate_ebpf_user_retained"]
                or numbers["candidate_verilog_emulator_ready"]
                != numbers["candidate_verilog_emulator_retained"]
                or numbers["candidate_wasm_internal"]
                != numbers["candidate_wasm_retained"]
                or numbers["ebpf_completed"]
                != numbers["ebpf_kernel_completed"] + numbers["ebpf_user_completed"]
                or numbers["ebpf_completed"] > numbers["ebpf_attempted"]
                or numbers["verilog_emulator_completed"]
                > numbers["verilog_emulator_attempted"]
                or numbers["wasm_completed"] > numbers["wasm_attempted"]
                or numbers["ebpf_completed"]
                + numbers["verilog_emulator_completed"]
                + numbers["wasm_completed"]
                == 0
            ):
                fail("PolyASM terminal has inconsistent backend execution accounting")
            found.append(Terminal(
                "consumer", "guest", numbers["run_tag"],
                numbers["observed_bytes"], values["fold"],
                numbers["fold_value"], artifact=values["artifact"],
                output_identity=values["output_identity"],
                oracle_identity=values["oracle_identity"],
            ))
        elif line.startswith("POLYASM_EPIPE_TERMINAL"):
            fail(f"malformed PolyASM terminal receipt: {line!r}")
    return found


def lane_qualification_records(text: str, challenge: int) -> list[dict[str, object]]:
    if "POLYASM_EPIPE_LANE_QUALIFICATION_ERROR" in text:
        fail("ePipe lane qualification reported a fail-closed backend error")
    rows: list[dict[str, object]] = []
    for line in text.splitlines():
        if not line.startswith("POLYASM_EPIPE_LANE_QUALIFICATION "):
            continue
        match = LANE_QUALIFICATION.fullmatch(line)
        if match is None:
            fail(f"malformed ePipe lane qualification receipt: {line!r}")
        row: dict[str, object] = match.groupdict()
        for key in ("challenge", "output", "prepared", "executed", "completed"):
            row[key] = int(str(row[key]))
        rows.append(row)
    # The four generation-1 transports are reference-only candidates the
    # planner never selects, so a receipt naming one would name a lane that
    # did not execute. Each row is the generation-2 backend that actually
    # prepared, executed and completed the isolated optimal plan.
    expected = {
        "ebpf-kernel": ("linux-kernel", "none", "linux-kernel-region-v1"),
        "ebpf-user": ("user-space", "none", "internal-user-ebpf-region-v1"),
        "verilog-emulator": ("device", "polyasm-verilog-emulator", "internal-verilog-region-v1"),
        "wasm": ("user-space", "none", "internal-wasm-region-v1"),
    }
    if len(rows) != len(expected) or {str(row["lane"]) for row in rows} != set(expected):
        fail(f"ePipe lane qualification requires exactly four unique receipts: {rows!r}")
    for row in rows:
        lane = str(row["lane"])
        if (
            (row["scope"], row["device"], row["backend"]) != expected[lane]
            or row["challenge"] != challenge
            or row["output"] != challenge
            or not (row["prepared"] == row["executed"] == row["completed"] == 1)
        ):
            fail(f"ePipe lane qualification receipt is inconsistent: {row!r}")
    return rows


def child_environment(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    result = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C", "LANG": "C", "NO_COLOR": "1"}
    if extra:
        result.update(extra)
    return result


def affinity(cpus: Sequence[int], cgroup: Path | None = None):
    parent = os.getpid()

    def configure() -> None:
        os.setsid()
        configure_child_lifetime(parent)
        if cpus:
            os.sched_setaffinity(0, set(cpus))
        if cgroup is not None:
            descriptor = os.open(cgroup / "cgroup.procs", os.O_WRONLY | os.O_CLOEXEC)
            try:
                os.write(descriptor, str(os.getpid()).encode("ascii"))
            finally:
                os.close(descriptor)
    return configure


LANDLOCK_CREATE_RULESET = 444
LANDLOCK_ADD_RULE = 445
LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
PR_SET_PDEATHSIG = 1
PR_SET_NO_NEW_PRIVS = 38
PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37


class LandlockRuleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class LandlockPathBeneath(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int),
    ]


def validate_no_inherited_writable_cgroup_fd() -> None:
    for entry in Path("/proc/self/fd").iterdir():
        try:
            fd = int(entry.name)
            flags = fcntl_getfl(fd)
            descriptor_flags = fcntl_getfd(fd)
            target = entry.readlink()
        except (FileNotFoundError, OSError):
            continue
        inherited = fd <= 2 or descriptor_flags & 1 == 0
        writable = flags & os.O_ACCMODE in (os.O_WRONLY, os.O_RDWR)
        if inherited and writable and (
            target == Path("/sys/fs/cgroup")
            or target.is_relative_to("/sys/fs/cgroup")
        ):
            fail(
                f"inherited writable cgroup descriptor is forbidden: "
                f"fd={fd} target={target}"
            )


def fcntl_getfl(fd: int) -> int:
    import fcntl

    return fcntl.fcntl(fd, fcntl.F_GETFL)


def fcntl_getfd(fd: int) -> int:
    import fcntl

    return fcntl.fcntl(fd, fcntl.F_GETFD)


@dataclass(frozen=True, order=True)
class ProcessIdentity:
    pid: int
    start_ticks: int


def configure_child_lifetime(parent: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "set child parent-death signal")
    if os.getppid() != parent:
        os.kill(os.getpid(), signal.SIGKILL)


def process_record(pid: int) -> tuple[ProcessIdentity, int, int, str] | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    marker = stat.rfind(") ")
    if marker < 0:
        fail(f"malformed /proc/{pid}/stat during descendant audit")
    fields = stat[marker + 2 :].split()
    if len(fields) <= 19:
        fail(f"short /proc/{pid}/stat during descendant audit")
    return (
        ProcessIdentity(pid, int(fields[19])),
        int(fields[1]),
        int(fields[2]),
        fields[0],
    )


def direct_child_identities() -> tuple[ProcessIdentity, ...]:
    children = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        record = process_record(int(entry.name))
        if record is not None and record[1] == os.getpid():
            children.append(record[0])
    return tuple(sorted(children))


def reap_adopted_children() -> int:
    reaped = 0
    while True:
        try:
            pid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid == 0:
            break
        reaped += 1
    return reaped


def signal_process_identity(identity: ProcessIdentity, value: int) -> None:
    current = process_record(identity.pid)
    if current is None:
        return
    if current[0] != identity:
        fail(
            f"descendant PID was reused before signal: "
            f"expected={identity!r} current={current[0]!r}"
        )
    try:
        os.kill(identity.pid, value)
    except ProcessLookupError:
        return
    except PermissionError as error:
        fail(f"cannot signal adopted descendant {identity!r}: {error}")


def cleanup_adopted_descendants(timeout_seconds: float) -> set[ProcessIdentity]:
    global ADOPTED_DESCENDANT_IDENTITIES
    if timeout_seconds <= 0:
        fail("adopted-descendant cleanup timeout is nonpositive")
    discovered: set[ProcessIdentity] = set()
    reap_adopted_children()
    for value in (signal.SIGTERM, signal.SIGKILL):
        deadline = time.monotonic() + timeout_seconds
        while True:
            reap_adopted_children()
            children = direct_child_identities()
            discovered.update(children)
            if not children:
                ADOPTED_DESCENDANT_IDENTITIES.update(
                    (identity.pid, identity.start_ticks)
                    for identity in discovered
                )
                return discovered
            for identity in children:
                signal_process_identity(identity, value)
            if time.monotonic() >= deadline:
                break
            time.sleep(supervision_poll())
    reap_adopted_children()
    remaining = direct_child_identities()
    discovered.update(remaining)
    ADOPTED_DESCENDANT_IDENTITIES.update(
        (identity.pid, identity.start_ticks) for identity in discovered
    )
    if remaining:
        fail(
            "adopted descendants survived bounded TERM/KILL cleanup: "
            f"{remaining!r}"
        )
    return discovered


def enable_child_subreaper() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "enable child-subreaper mode")
    observed = ctypes.c_int()
    if libc.prctl(PR_GET_CHILD_SUBREAPER, ctypes.byref(observed), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "query child-subreaper mode")
    if observed.value != 1:
        fail("kernel did not retain child-subreaper mode")
    reap_adopted_children()
    baseline = direct_child_identities()
    if baseline:
        fail(f"exact campaign began with adopted child residue: {baseline!r}")


def restrict_landlock_writes(write_root: Path) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    abi = libc.syscall(
        LANDLOCK_CREATE_RULESET,
        0,
        0,
        LANDLOCK_CREATE_RULESET_VERSION,
    )
    if abi < 1:
        raise OSError(ctypes.get_errno(), "Landlock ABI is unavailable")
    attributes = LandlockRuleset(LANDLOCK_ACCESS_FS_WRITE_FILE)
    ruleset = libc.syscall(
        LANDLOCK_CREATE_RULESET,
        ctypes.byref(attributes),
        ctypes.sizeof(attributes),
        0,
    )
    if ruleset < 0:
        raise OSError(ctypes.get_errno(), "create Landlock ruleset")
    try:
        for path in (write_root, Path("/dev/null")):
            descriptor = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = LandlockPathBeneath(
                    LANDLOCK_ACCESS_FS_WRITE_FILE,
                    descriptor,
                )
                if libc.syscall(
                    LANDLOCK_ADD_RULE,
                    ruleset,
                    1,
                    ctypes.byref(rule),
                    0,
                ) != 0:
                    raise OSError(ctypes.get_errno(), "add Landlock rule")
            finally:
                os.close(descriptor)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "set no-new-privileges")
        if libc.syscall(LANDLOCK_RESTRICT_SELF, ruleset, 0) != 0:
            raise OSError(ctypes.get_errno(), "restrict with Landlock")
    finally:
        os.close(ruleset)


def profile_preexec(cpus: Sequence[int], write_root: Path):
    canonical = write_root.resolve(strict=True)
    parent = os.getpid()

    def configure() -> None:
        os.setsid()
        configure_child_lifetime(parent)
        if cpus:
            os.sched_setaffinity(0, set(cpus))
        restrict_landlock_writes(canonical)

    return configure


def configure_supervision(contract: Mapping[str, str]) -> None:
    global SUPERVISION_CONTRACT
    poll = int(contract["poll_ms"]) / 1000.0
    grace = int(contract["kill_grace_ms"]) / 1000.0
    if poll <= 0 or grace <= 0:
        fail("protected supervision poll/grace is nonpositive")
    SUPERVISION_CONTRACT = poll, grace


def supervision_poll() -> float:
    if SUPERVISION_CONTRACT is None:
        fail("supervision contract was not configured from protected input")
    return SUPERVISION_CONTRACT[0]


def supervision_grace() -> float:
    if SUPERVISION_CONTRACT is None:
        fail("supervision contract was not configured from protected input")
    return SUPERVISION_CONTRACT[1]


def terminate(process: subprocess.Popen[str]) -> None:
    if SUPERVISION_CONTRACT is None:
        fail("supervision contract was not configured from protected input")
    poll, grace = SUPERVISION_CONTRACT
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + grace
    while process.poll() is None and time.monotonic() < deadline:
        time.sleep(poll)
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + grace
        while process.poll() is None and time.monotonic() < deadline:
            time.sleep(poll)
        if process.poll() is None:
            fail(f"child process group {process.pid} survived SIGKILL grace")


def sample_process_tree(processes: Sequence[subprocess.Popen[str]], stop: threading.Event, interval: float, result: dict[str, object], scope: "ProfileScope | None" = None) -> None:
    try:
        peak_rss = peak_cgroup = samples = max_members = 0
        while not stop.is_set():
            rss = 0
            sampled_pids = scope.live_group_identities().keys() if scope is not None else (process.pid for process in processes)
            for pid in sampled_pids:
                status = Path(f"/proc/{pid}/status")
                try:
                    text = status.read_text(encoding="ascii")
                except FileNotFoundError:
                    continue
                if match := re.search(r"^VmRSS:\s+([0-9]+) kB$", text, re.MULTILINE):
                    rss += int(match.group(1))
            if scope is not None:
                current = int((scope.path / "memory.current").read_text().strip())
                peak = int((scope.path / "memory.peak").read_text().strip())
                members = scope.sample_exact_membership()
                current = max(current, peak)
                max_members = max(max_members, members)
            else:
                current = cgroup_snapshot()[1]
            peak_rss = max(peak_rss, rss)
            peak_cgroup = max(peak_cgroup, current)
            samples += 1
            stop.wait(interval)
        result.update(peak_rss_kib=peak_rss, peak_cgroup_bytes=peak_cgroup, memory_samples=samples, scope_max_members=max_members)
    except BaseException as error:
        result["sampler_error"] = repr(error)


class ProfileScope:
    def __init__(self, systemd_run: Path, command: Sequence[str], environment: Mapping[str, str], cpus: Sequence[int], readiness_seconds: float, cleanup_seconds: float, write_root: Path, minimum_pids: int = 3):
        self.unit = f"polyasm-epipe-profile-{os.getpid()}-{time.time_ns()}.scope"
        self.systemctl = regular_file(systemd_run.parent / "systemctl", executable=True)
        self.argv = (str(systemd_run), "--user", "--scope", "--quiet", "--collect", "--expand-environment=no", "--slice=app.slice", f"--unit={self.unit[:-6]}", "--property=MemoryAccounting=yes", "--", *map(str, command))
        prepared_environment = child_environment(environment)
        validate_no_inherited_writable_cgroup_fd()
        prepared_preexec = profile_preexec(cpus, write_root)
        self.started_ns = raw_ns()
        self.leader = subprocess.Popen(self.argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=prepared_environment, preexec_fn=prepared_preexec)
        deadline = time.monotonic() + readiness_seconds
        self.cleanup_seconds = cleanup_seconds
        self.minimum_pids = minimum_pids
        self.path = None
        while time.monotonic() < deadline:
            result = subprocess.run([str(self.systemctl), "--user", "show", "-p", "ControlGroup", "--value", self.unit], capture_output=True, text=True, env=child_environment(), check=False, preexec_fn=affinity(()))
            value = result.stdout.strip()
            if result.returncode == 0 and value:
                candidate = Path("/sys/fs/cgroup") / value.lstrip("/")
                if candidate.is_dir() and "/app.slice/" in f"/{value.lstrip('/')}" and candidate.name == self.unit and os.access(candidate / "cgroup.procs", os.W_OK):
                    self.path = candidate
                    break
            time.sleep(supervision_poll())
        if self.path is None:
            terminate(self.leader)
            fail("transient app.slice profile scope was not ready within 10000ms")
        required = ("cgroup.procs", "cgroup.type", "memory.current", "memory.peak", "memory.events", "memory.swap.peak", "memory.swap.events", "pids.peak")
        absent = [name for name in required if not (self.path / name).is_file()]
        if absent or (self.path / "cgroup.type").read_text(encoding="ascii") != "domain\n":
            terminate(self.leader)
            fail(f"transient profile scope lacks exact cgroup-v2 domain interfaces: {absent}")
        self.baseline = int((self.path / "memory.current").read_text().strip())
        identity = self.process_identity(self.leader.pid)
        if identity is None or identity[1] != self.leader.pid or identity[2] in ("Z", "X", "x"):
            terminate(self.leader)
            fail(f"profile scope leader lacks isolated live PGID identity: {identity}")
        self.leader_start_ticks = identity[3]
        self.exact_samples = 0
        self.identity_evidence: set[str] = set()
        self.sample_errors: list[str] = []
        self.completion_evidence: dict[str, object] | None = None

    @staticmethod
    def process_identity(pid: int) -> tuple[int, int, str, int] | None:
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        except FileNotFoundError:
            return None
        marker = stat.rfind(") ")
        if marker < 0:
            fail(f"malformed /proc/{pid}/stat")
        fields = stat[marker + 2:].split()
        if len(fields) <= 19:
            fail(f"short /proc/{pid}/stat")
        return pid, int(fields[2]), fields[0], int(fields[19])

    def live_group_identities(self) -> dict[int, int]:
        values: dict[int, int] = {}
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            identity = self.process_identity(int(entry.name))
            if identity is not None and identity[1] == self.leader.pid and identity[2] not in ("Z", "X", "x"):
                values[identity[0]] = identity[3]
        return values

    def sample_exact_membership(self) -> int:
        before = self.live_group_identities()
        if not before:
            return 0
        direct_pids = tuple(sorted(int(value) for value in (self.path / "cgroup.procs").read_text(encoding="ascii").splitlines()))
        direct_values = [self.process_identity(pid) for pid in direct_pids]
        if any(value is None or value[2] in ("Z", "X", "x") for value in direct_values):
            return 0
        wrong_groups = [value for value in direct_values if value is not None and value[1] != self.leader.pid]
        if wrong_groups:
            self.sample_errors.append(f"direct scope members escape leader PGID {self.leader.pid}: {wrong_groups!r}")
            return 0
        direct = {value[0]: value[3] for value in direct_values if value is not None}
        after = self.live_group_identities()
        if before != after:
            return 0
        if direct != before:
            if all(direct.get(pid) == start for pid, start in before.items()):
                return 0
            self.sample_errors.append(f"before={before!r} direct={direct!r} after={after!r}")
            return 0
        self.exact_samples += 1
        self.identity_evidence.add("|".join(f"{pid}:{start}" for pid, start in sorted(before.items())))
        return len(direct)

    def capture_completion(self) -> None:
        members = tuple(int(value) for value in (self.path / "cgroup.procs").read_text().splitlines())
        events = dict(line.split() for line in (self.path / "memory.events").read_text().splitlines())
        swap_events = dict(line.split() for line in (self.path / "memory.swap.events").read_text().splitlines())
        swap_peak = int((self.path / "memory.swap.peak").read_text().strip())
        pids_peak = int((self.path / "pids.peak").read_text().strip())
        if self.sample_exact_membership() < 1 or self.sample_errors or self.exact_samples < 1 or pids_peak < self.minimum_pids:
            terminate(self.leader)
            fail(f"profile exact membership/pids evidence failed: samples={self.exact_samples} pids_peak={pids_peak} errors={self.sample_errors}")
        if any(int(events.get(key, "0")) for key in ("low", "high", "max", "oom", "oom_kill", "oom_group_kill")) or any(int(value) for value in swap_events.values()) or swap_peak != 0:
            terminate(self.leader)
            fail(f"profile cgroup events failed: events={events} swap_events={swap_events} swap_peak={swap_peak}")
        self.completion_evidence = {"direct_members_at_completion": "|".join(map(str, members)), "memory_events_zero": 1, "swap_events_zero": 1, "swap_peak_bytes": swap_peak, "pids_peak": pids_peak}

    def finish(self) -> dict[str, object]:
        if self.completion_evidence is None:
            fail("profile cgroup lacks a post-completion pre-release snapshot")
        if self.leader.poll() is None:
            fail("profile completion barrier was not released before scope finish")
        started = time.monotonic()
        while self.path.exists() and time.monotonic() - started < self.cleanup_seconds:
            time.sleep(supervision_poll())
        if self.path.exists():
            fail(f"profile cgroup lifecycle removal failed: path={self.path}")
        return {"unit": self.unit, **self.completion_evidence, "exact_member_identities": ";".join(sorted(self.identity_evidence)), "exact_membership_samples": self.exact_samples, "removed_within_ms": int((time.monotonic() - started) * 1000)}


def run(argv: Sequence[str], timeout: int, cpus: Sequence[int], *, env: Mapping[str, str] | None = None, stdin: BinaryIO | None = None, pass_fds: Sequence[int] = (), timing: tuple[argparse.Namespace, str] | None = None) -> Completed:
    prepared_argv = tuple(map(str, argv))
    prepared_env = child_environment(env)
    trial = DynstatTrial(*timing) if timing is not None else None
    fallback_started = raw_ns()
    process = subprocess.Popen(prepared_argv, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=prepared_env, preexec_fn=affinity(cpus), pass_fds=tuple(pass_fds))
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        terminate(process)
        stdout, stderr = process.communicate()
        if trial is not None:
            trial.stop()
        fail(f"command timed out after {timeout}s: {argv!r}\n{stdout}\n{stderr}")
    if trial is None:
        fallback_stopped = raw_ns()
        measured = DynstatTiming(
            fallback_started,
            fallback_stopped,
            fallback_stopped - fallback_started,
        )
    else:
        measured = trial.stop()
    rc = process.returncode
    require_process_groups_gone([process], supervision_grace())
    return Completed(prepared_argv, rc, -rc if rc < 0 else 0, measured.elapsed_ns, stdout, stderr, start_ns=measured.start_ns, stop_ns=measured.stop_ns)


def write_log(path: Path, completed: Sequence[Completed]) -> str:
    with path.open("x", encoding="utf-8", newline="\n") as output:
        for index, item in enumerate(completed):
            output.write(f"endpoint={index} argv={json.dumps(item.argv)} rc={item.rc} signal={item.signal} elapsed_ns={item.elapsed_ns}\n")
            output.write("[stdout]\n" + item.stdout)
            if item.stdout and not item.stdout.endswith("\n"):
                output.write("\n")
            output.write("[stderr]\n" + item.stderr)
            if item.stderr and not item.stderr.endswith("\n"):
                output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    return sha256_file(path)


def require_success(items: Sequence[Completed], label: str) -> None:
    failed = [item for item in items if item.rc != 0 or item.signal != 0]
    if failed:
        fail(f"{label} failed: " + "; ".join(f"rc={item.rc} signal={item.signal} argv={item.argv!r}\n{item.stdout}\n{item.stderr}" for item in failed))


def run_lane_qualification(args: argparse.Namespace, output: Path) -> dict[str, object]:
    challenge = CAPABILITY_CRC32C
    completed = run(
        [str(args.adapter)],
        args.arm_timeout,
        (),
        env={
            "POLYASM_EPIPE_EXACT_MODE": "lane-qualification",
            "POLYASM_EPIPE_QUALIFICATION_VALUE": str(challenge),
        },
    )
    log = output / "lane-qualification.log"
    log_sha256 = write_log(log, [completed])
    require_success([completed], "ePipe synthetic lane qualification")
    rows = lane_qualification_records(
        completed.stdout + "\n" + completed.stderr,
        challenge,
    )
    receipt = output / "lane-qualification.csv"
    write_csv(receipt, tuple(rows[0]), rows)
    return {
        "schema": "polyasm-epipe-lane-qualification-v1",
        "environment": "four-separate-synthetic-module-runs",
        "default_run_completion_claim": "selected-only",
        "candidate_coverage_promoted_to_completion": False,
        "kernel_loader_verifier_unavailable": "fail-closed",
        "lanes": [row["lane"] for row in rows],
        "receipts": len(rows),
        "challenge": challenge,
        "log": str(log),
        "log_sha256": log_sha256,
        "receipt": str(receipt),
        "receipt_sha256": sha256_file(receipt),
        "status": "pass",
    }


def validate_terminal_set(found: Sequence[Terminal], arm: str, expected_bytes: int, fold: str, expected_fold: int, requested: int, expected_artifact: str | None = None) -> tuple[int, str]:
    expected_keys = {
        "guest": {("producer", "host", None, None), ("consumer", "guest", None, None)},
        "host": {("producer", "host", None, None), ("consumer", "host", None, None)},
        "window": {("producer", "window", "producer", "send"), ("consumer", "window", "consumer", "receive")},
        "pipe": {("stamp", "pipe", "stamp", "send"), ("verify", "pipe", "verify", "receive")},
        "tcp": {("stamp", "tcp", "connect", "send"), ("stamp", "tcp", "connect", "receive"), ("verify", "tcp", "accept", "send"), ("verify", "tcp", "accept", "receive")},
    }[arm]
    keys = {(value.role, value.origin, value.endpoint, value.direction) for value in found}
    if keys != expected_keys or len(found) != len(expected_keys):
        fail(f"{arm} terminal set differs: found={keys} expected={expected_keys}")
    tags = {value.run_tag for value in found}
    if len(tags) != 1:
        fail(f"{arm} terminal run tags disagree: {tags}")
    for value in found:
        if (value.observed_bytes, value.fold, value.fold_value) != (expected_bytes, fold, expected_fold):
            fail(f"{arm} terminal payload oracle differs: {value}")
        if arm in ("window", "pipe", "tcp"):
            if value.requested != requested or not value.set_ok:
                fail(f"{arm} transport request/set evidence differs: {value}")
            if arm in ("window", "pipe") and value.effective != requested:
                fail(f"{arm} effective transport bytes differ: {value}")
            if arm == "tcp" and (value.effective is None or value.effective < requested or value.nodelay != "true"):
                fail(f"TCP transport fallback/nodelay evidence differs: {value}")
    if arm == "guest":
        guest = [value for value in found if value.origin == "guest"]
        if (
            expected_artifact is None
            or len(guest) != 1
            or guest[0].artifact != expected_artifact
            or guest[0].output_identity != guest[0].oracle_identity
        ):
            fail("guest terminal is not bound to the loaded module/output oracle")
    effective = "|".join(str(value.effective) for value in found if value.effective is not None)
    return next(iter(tags)), effective


def validate_region_header(
    region: Path,
    evidence: Path,
    found: Sequence[Terminal],
    expected_bytes: int,
    expected_fold_name: str,
    expected_fold_value: int,
    region_bytes: int,
    chunk_bytes: int,
    capacity: int,
    pool_min_chunks: int,
    consumer_origin: str,
) -> int:
    if region.stat().st_size != region_bytes:
        fail(
            f"region byte length {region.stat().st_size} != "
            f"{region_bytes}: {region}"
        )
    with region.open("rb") as stream:
        header = stream.read(1288)
        if len(header) != 1288:
            fail(f"region lacks the complete protected header: {region}")

    def slot(offset: int) -> int:
        end = offset + 8
        if end > len(header):
            fail(f"region header lacks eight-byte slot at {offset}: {region}")
        return int.from_bytes(header[offset:end], "little")

    active_chunks = 1 << (capacity - 1).bit_length()
    expected = {
        "magic": (slot(0), int.from_bytes(b"CXLPOOL4", "little")),
        "layout_version": (slot(64), 6),
        "terminal": (slot(448), 1),
        "checksum": (slot(512), expected_fold_value),
        "final_bytes": (slot(576), expected_bytes),
        "fold_kind": (slot(640), 1 if expected_fold_name == "fnv" else 2),
        "chunk_size": (slot(704), chunk_bytes),
        "region_size": (slot(768), region_bytes),
        "ring_capacity": (slot(896), capacity),
        "epoch_slots": (slot(1024), active_chunks),
        "pool_chunks": (slot(1216), active_chunks),
        "pool_min_chunks": (slot(1280), pool_min_chunks),
    }
    drift = {name: pair for name, pair in expected.items() if pair[0] != pair[1]}
    if drift:
        fail(f"region header differs from protected layout: {drift}")
    request_nonce = slot(128)
    run_nonce = slot(192)
    prepare_seq = slot(256)
    produced = slot(320)
    consumed = slot(384)
    if request_nonce == 0 or request_nonce != run_nonce:
        fail(f"region nonce mismatch request={request_nonce} run={run_nonce}")
    if prepare_seq & 1:
        fail(f"region prepare_seq is odd: {prepare_seq}")
    if produced == 0 or produced != consumed:
        fail(f"region cursors disagree: produced={produced} consumed={consumed}")
    identities = {(value.role, value.origin) for value in found}
    expected_identities = {("producer", "host"), ("consumer", consumer_origin)}
    if len(found) != 2 or identities != expected_identities:
        fail(
            f"region terminal identity set {identities} != {expected_identities}"
        )
    for value in found:
        if (
            value.run_tag != run_nonce
            or value.observed_bytes != expected_bytes
            or value.fold != expected_fold_name
            or value.fold_value != expected_fold_value
        ):
            fail(f"terminal is not bound to final region header: {value}")
    with evidence.open("xb") as stream:
        stream.write(header)
        stream.flush()
        os.fsync(stream.fileno())
    return run_nonce


def geometry_args(region: Path, region_bytes: int, chunk: int, capacity: int, timeout_ms: int, fold: str) -> list[str]:
    return ["--path", str(region), "--size", str(region_bytes), "--chunk-size", str(chunk), "--ring-capacity", str(capacity), "--pool-min-chunks", str(capacity), "--timeout-ms", str(timeout_ms), "--fold", fold]


def process_affinity(pid: int) -> tuple[int, ...]:
    return tuple(sorted(os.sched_getaffinity(pid)))


def require_child_affinity(process: subprocess.Popen[str], expected: Sequence[int], label: str) -> None:
    observed = process_affinity(process.pid)
    if observed != tuple(sorted(expected)):
        terminate(process)
        fail(f"{label} child affinity {observed} != declared {tuple(sorted(expected))}")


def require_process_groups_gone(processes: Sequence[subprocess.Popen[str]], timeout_seconds: float) -> int:
    started = raw_ns()
    deadline = time.monotonic() + timeout_seconds
    pending = {process.pid for process in processes}
    while pending and time.monotonic() < deadline:
        for pid in tuple(pending):
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                pending.remove(pid)
            except PermissionError:
                fail(f"cannot audit completed child process group {pid}")
        if pending:
            time.sleep(supervision_poll())
    if pending:
        for process in processes:
            terminate(process)
        fail(f"declared peer process groups leaked descendants: {sorted(pending)}")
    escaped = cleanup_adopted_descendants(timeout_seconds)
    if escaped:
        fail(
            "declared peer spawned descendants that escaped its process group: "
            f"{sorted(escaped)!r}"
        )
    return raw_ns() - started


def run_epipe_arm(args: argparse.Namespace, arm: str, payload: Path, region: Path, region_bytes: int, chunk: int, capacity: int, capability: int, timeout_ms: int, fold: str, expected_fold: int, cpus: PlacementCpus, profile_sampling: bool) -> tuple[list[Completed], list[Terminal]]:
    with region.open("xb") as stream:
        stream.truncate(region_bytes)
    common = geometry_args(region, region_bytes, chunk, capacity, timeout_ms, fold)
    producer_argv = [str(args.runner), "produce", "--input", str(payload), *common]
    if profile_sampling:
        fail("profile sampling must use the same-PGID supervisor path")
    consumer_env = None
    if arm == "guest":
        consumer_argv = [str(args.adapter)]
        consumer_env = {
            "POLYASM_EPIPE_EXACT_MODE": "consume",
            "POLYASM_EPIPE_GUEST_MODULE": str(args.polyasm_module),
            "POLYASM_EPIPE_REGION": str(region),
            "POLYASM_EPIPE_CAPABILITY": str(capability),
            "POLYASM_EPIPE_REGION_BYTES": str(region_bytes),
            "POLYASM_EPIPE_CHUNK_BYTES": str(chunk),
            "POLYASM_EPIPE_RING_CAPACITY": str(capacity),
            "POLYASM_EPIPE_POOL_MIN_CHUNKS": str(capacity),
            "POLYASM_EPIPE_TIMEOUT_MS": str(timeout_ms),
            "POLYASM_EPIPE_EXPECTED_BYTES": str(payload.stat().st_size),
            "POLYASM_EPIPE_EXPECTED_FOLD_VALUE": str(expected_fold),
            "POLYASM_EPIPE_FOLD": fold,
        }
    elif arm == "host":
        consumer_argv = [str(args.runner), "host-consume", *common, "--capability", str(capability)]
    else:
        fail(f"internal ePipe arm is not guest/host: {arm}")
    producer_env = child_environment()
    prepared_consumer_env = child_environment(consumer_env)
    producer_preexec = affinity(cpus.producer)
    consumer_preexec = affinity(cpus.consumer)
    trial = DynstatTrial(args, f"{arm}-{region.name}")
    producer: subprocess.Popen[str] | None = None
    consumer: subprocess.Popen[str] | None = None
    memory: dict[str, object] = {}
    try:
        producer = subprocess.Popen(producer_argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=producer_env, preexec_fn=producer_preexec)
        require_child_affinity(producer, cpus.producer, "producer")
        consumer = subprocess.Popen(consumer_argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=prepared_consumer_env, preexec_fn=consumer_preexec)
        require_child_affinity(consumer, cpus.consumer, "consumer")
        deadline = time.monotonic() + args.arm_timeout
        consumer_stdout, consumer_stderr = consumer.communicate(timeout=bounded_timeout(args, max(0.001, deadline - time.monotonic())))
        if consumer.returncode != 0:
            terminate(producer)
        producer_stdout, producer_stderr = producer.communicate(timeout=bounded_timeout(args, max(0.001, deadline - time.monotonic())))
    except BaseException:
        if consumer is not None:
            terminate(consumer)
        if producer is not None:
            terminate(producer)
        trial.stop()
        raise
    measured = trial.stop()
    assert producer is not None and consumer is not None
    completed = [
        Completed(tuple(producer_argv), producer.returncode, -producer.returncode if producer.returncode < 0 else 0, measured.elapsed_ns, producer_stdout, producer_stderr, **memory, start_ns=measured.start_ns, stop_ns=measured.stop_ns),
        Completed(tuple(consumer_argv), consumer.returncode, -consumer.returncode if consumer.returncode < 0 else 0, measured.elapsed_ns, consumer_stdout, consumer_stderr, **memory, start_ns=measured.start_ns, stop_ns=measured.stop_ns),
    ]
    cleanup_ns = require_process_groups_gone([producer, consumer], args.kill_grace)
    if cleanup_ns > args.kill_grace * 1_000_000_000:
        fail(f"declared peer cleanup exceeded protected kill grace: {cleanup_ns}ns")
    require_success(completed, arm)
    observed = terminals("\n".join(item.stdout + "\n" + item.stderr for item in completed))
    validate_region_header(
        region,
        region.with_suffix(".header.bin"),
        observed,
        payload.stat().st_size,
        fold,
        expected_fold,
        region_bytes,
        chunk,
        capacity,
        capacity,
        "guest" if arm == "guest" else "host",
    )
    region.unlink()
    return completed, observed


def run_window_arm(args: argparse.Namespace, payload: Path, fold: str, chunk: int, capacity: int, run_tag: int, cpus: PlacementCpus) -> tuple[list[Completed], list[Terminal]]:
    with payload.open("rb") as source:
        completed = run([str(args.foldwindow), "--fold", fold, "--chunk-size", str(chunk), "--window-slots", str(capacity), "--run-tag", str(run_tag)], bounded_timeout(args, args.arm_timeout), cpus.base, stdin=source, timing=(args, f"window-{run_tag}"))
    require_success([completed], "window")
    return [completed], terminals(completed.stdout + "\n" + completed.stderr)


def run_pipe_arm(args: argparse.Namespace, payload: Path, root: Path, fold: str, chunk: int, capacity: int, run_tag: int, cpus: PlacementCpus) -> tuple[list[Completed], list[Terminal]]:
    data = root.with_suffix(".data.fifo")
    acknowledgements = root.with_suffix(".ack.fifo")
    os.mkfifo(data, 0o600)
    os.mkfifo(acknowledgements, 0o600)
    data_holder = os.open(data, os.O_RDWR)
    try:
        verify_stdin = os.fdopen(os.dup(data_holder), "rb", buffering=0)
        verify_argv = [str(args.foldpipe), "verify", "--fold", fold, "--chunk-size", str(chunk), "--credit-chunks", str(capacity), "--ack-write", str(acknowledgements), "--run-tag", str(run_tag)]
        source = payload.open("rb")
        stamp_stdout = os.fdopen(os.dup(data_holder), "wb", buffering=0)
        stamp_argv = [str(args.foldpipe), "stamp", "--fold", fold, "--chunk-size", str(chunk), "--credit-chunks", str(capacity), "--ack-read", str(acknowledgements), "--run-tag", str(run_tag)]
        verify_env = child_environment()
        stamp_env = child_environment()
        verify_preexec = affinity(cpus.consumer)
        stamp_preexec = affinity(cpus.producer)
        trial = DynstatTrial(args, f"pipe-{run_tag}")
        deadline = time.monotonic() + args.arm_timeout
        verify = subprocess.Popen(verify_argv, stdin=verify_stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=verify_env, preexec_fn=verify_preexec)
        require_child_affinity(verify, cpus.consumer, "pipe consumer")
        try:
            stamp = subprocess.Popen(stamp_argv, stdin=source, stdout=stamp_stdout, stderr=subprocess.PIPE, text=True, env=stamp_env, preexec_fn=stamp_preexec)
            require_child_affinity(stamp, cpus.producer, "pipe producer")
            stamp_stdout.close()
            try:
                stamp_stderr = stamp.communicate(timeout=bounded_timeout(args, max(0.001, deadline - time.monotonic())))[1]
                verify_stdout, verify_stderr = verify.communicate(timeout=bounded_timeout(args, max(0.001, deadline - time.monotonic())))
            except BaseException:
                terminate(stamp)
                terminate(verify)
                trial.stop()
                raise
        finally:
            source.close()
        measured = trial.stop()
        completed = [Completed(tuple(stamp_argv), stamp.returncode, -stamp.returncode if stamp.returncode < 0 else 0, measured.elapsed_ns, "", stamp_stderr, start_ns=measured.start_ns, stop_ns=measured.stop_ns), Completed(tuple(verify_argv), verify.returncode, -verify.returncode if verify.returncode < 0 else 0, measured.elapsed_ns, verify_stdout, verify_stderr, start_ns=measured.start_ns, stop_ns=measured.stop_ns)]
        require_process_groups_gone([stamp, verify], args.kill_grace)
    finally:
        os.close(data_holder)
        data.unlink(missing_ok=True)
        acknowledgements.unlink(missing_ok=True)
    require_success(completed, "pipe")
    return completed, terminals("\n".join(item.stdout + "\n" + item.stderr for item in completed))


def run_tcp_arm(args: argparse.Namespace, payload: Path, fold: str, chunk: int, capacity: int, run_tag: int, cpus: PlacementCpus) -> tuple[list[Completed], list[Terminal]]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.set_inheritable(True)
    address = f"127.0.0.1:{listener.getsockname()[1]}"
    verify_argv = [str(args.foldpipe), "verify", "--fold", fold, "--chunk-size", str(chunk), "--credit-chunks", str(capacity), "--listen-fd", str(listener.fileno()), "--run-tag", str(run_tag)]
    stamp_argv = [str(args.foldpipe), "stamp", "--fold", fold, "--chunk-size", str(chunk), "--credit-chunks", str(capacity), "--connect", address, "--run-tag", str(run_tag)]
    source = payload.open("rb")
    verify_env = child_environment()
    stamp_env = child_environment()
    verify_preexec = affinity(cpus.consumer)
    stamp_preexec = affinity(cpus.producer)
    listener_fd = listener.fileno()
    trial = DynstatTrial(args, f"tcp-{run_tag}")
    deadline = time.monotonic() + args.arm_timeout
    verify = subprocess.Popen(verify_argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=verify_env, preexec_fn=verify_preexec, pass_fds=(listener_fd,))
    require_child_affinity(verify, cpus.consumer, "TCP consumer")
    listener.close()
    try:
        stamp = subprocess.Popen(stamp_argv, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=stamp_env, preexec_fn=stamp_preexec)
        require_child_affinity(stamp, cpus.producer, "TCP producer")
        try:
            stamp_stdout, stamp_stderr = stamp.communicate(timeout=bounded_timeout(args, max(0.001, deadline - time.monotonic())))
            verify_stdout, verify_stderr = verify.communicate(timeout=bounded_timeout(args, max(0.001, deadline - time.monotonic())))
        except BaseException:
            terminate(stamp)
            terminate(verify)
            trial.stop()
            raise
    finally:
        source.close()
    measured = trial.stop()
    completed = [Completed(tuple(stamp_argv), stamp.returncode, -stamp.returncode if stamp.returncode < 0 else 0, measured.elapsed_ns, stamp_stdout, stamp_stderr, start_ns=measured.start_ns, stop_ns=measured.stop_ns), Completed(tuple(verify_argv), verify.returncode, -verify.returncode if verify.returncode < 0 else 0, measured.elapsed_ns, verify_stdout, verify_stderr, start_ns=measured.start_ns, stop_ns=measured.stop_ns)]
    require_process_groups_gone([stamp, verify], args.kill_grace)
    require_success(completed, "tcp")
    return completed, terminals("\n".join(item.stdout + "\n" + item.stderr for item in completed))


def write_barrier(path: Path, body: str) -> None:
    with path.open("x", encoding="ascii", newline="\n") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def paths_overlap(left: Path, right: Path) -> bool:
    return (
        left == right
        or left.is_relative_to(right)
        or right.is_relative_to(left)
    )


def run_profile_arm(args: argparse.Namespace, payload: Path, root: Path, region_bytes: int, chunk: int, capacity: int, capability: int, timeout_ms: int, fold: str, expected_fold: int, cpus: PlacementCpus) -> tuple[list[Completed], list[Terminal]]:
    region = root.with_suffix(".region")
    with region.open("xb") as stream:
        stream.truncate(region_bytes)
    completion = root.with_suffix(".completion")
    release = root.with_suffix(".release")
    ready = root.with_suffix(".ready")
    start = root.with_suffix(".start")
    token = hashlib.sha256(f"profile-barrier-v1\n{root}\n{sha256_file(payload)}\n{fold}\n".encode()).hexdigest()
    completion_record = f"POLYASM_EPIPE_PROFILE_COMPLETION v=1 token={token} terminal=ready\n"
    release_record = f"POLYASM_EPIPE_PROFILE_RELEASE v=1 token={token} terminal=release\n"
    ready_record = f"POLYASM_EPIPE_PROFILE_READY v=1 token={token} terminal=ready\n"
    start_record = f"POLYASM_EPIPE_PROFILE_START v=1 token={token} terminal=start\n"
    write_root = Path(os.path.commonpath((args.work_dir, args.output))).resolve(strict=True)
    repository_root = args.repo.resolve(strict=True)
    if paths_overlap(write_root, repository_root):
        fail("profile Landlock write root overlaps the protected repository")
    if write_root == Path("/") or not args.work_dir.is_relative_to(write_root) or not args.output.is_relative_to(write_root):
        fail("profile Landlock work/output common root is not a bounded ancestor")
    allowed_probe = write_root / f"profile-landlock-allowed-{token}"
    allowed_record = f"POLYASM_EPIPE_PROFILE_LANDLOCK_ALLOWED v=1 token={token}\n"
    write_barrier(allowed_probe, "")
    environment = {
        "POLYASM_EPIPE_EXACT_MODE": "profile-supervisor",
        "POLYASM_EPIPE_RUNNER": str(args.runner),
        "POLYASM_EPIPE_INPUT": str(payload),
        "POLYASM_EPIPE_PRODUCER_CPUS": ",".join(map(str, cpus.producer)),
        "POLYASM_EPIPE_CONSUMER_CPUS": ",".join(map(str, cpus.consumer)),
        "POLYASM_EPIPE_PROFILE_COMPLETION": str(completion),
        "POLYASM_EPIPE_PROFILE_RELEASE": str(release),
        "POLYASM_EPIPE_PROFILE_READY": str(ready),
        "POLYASM_EPIPE_PROFILE_START": str(start),
        "POLYASM_EPIPE_PROFILE_BARRIER_TOKEN": token,
        "POLYASM_EPIPE_PROFILE_BARRIER_TIMEOUT_MS": str(args.arm_timeout * 1000),
        "POLYASM_EPIPE_PROFILE_WRITE_ROOT": str(write_root),
        "POLYASM_EPIPE_PROFILE_ALLOWED_PROBE": str(allowed_probe),
        "POLYASM_EPIPE_GUEST_MODULE": str(args.polyasm_module),
        "POLYASM_EPIPE_REGION": str(region),
        "POLYASM_EPIPE_CAPABILITY": str(capability),
        "POLYASM_EPIPE_REGION_BYTES": str(region_bytes),
        "POLYASM_EPIPE_CHUNK_BYTES": str(chunk),
        "POLYASM_EPIPE_RING_CAPACITY": str(capacity),
        "POLYASM_EPIPE_POOL_MIN_CHUNKS": str(capacity),
        "POLYASM_EPIPE_TIMEOUT_MS": str(timeout_ms),
        "POLYASM_EPIPE_EXPECTED_BYTES": str(payload.stat().st_size),
        "POLYASM_EPIPE_EXPECTED_FOLD_VALUE": str(expected_fold),
        "POLYASM_EPIPE_FOLD": fold,
    }
    trial = DynstatTrial(args, f"profile-{root.name}")
    try:
        scope = ProfileScope(args.systemd_run, [str(args.adapter)], environment, cpus.base, args.readiness_timeout, args.profile_cleanup_timeout, write_root)
    except BaseException:
        trial.stop()
        raise
    expected_prefix = (str(args.systemd_run), "--user", "--scope", "--quiet", "--collect", "--expand-environment=no", "--slice=app.slice")
    if scope.argv[:len(expected_prefix)] != expected_prefix or scope.argv[-2:] != ("--", str(args.adapter)) or "--property=MemoryAccounting=yes" not in scope.argv:
        terminate(scope.leader)
        fail("profile command is not an exact systemd transient scope adapter leader")
    memory: dict[str, object] = {}
    stop = threading.Event()
    sampler = threading.Thread(target=sample_process_tree, args=([scope.leader], stop, args.profile_sample_interval, memory, scope), daemon=True)
    sampler.start()
    deadline = time.monotonic() + args.arm_timeout
    try:
        readiness_deadline = time.monotonic() + args.readiness_timeout
        while not ready.is_file() and time.monotonic() < readiness_deadline and scope.leader.poll() is None:
            time.sleep(supervision_poll())
        if not ready.is_file() or ready.read_text(encoding="ascii") != ready_record:
            fail("profile supervisor lacks canonical pre-child readiness barrier")
        write_barrier(start, start_record)
        while not completion.is_file():
            if scope.leader.poll() is not None:
                stdout, stderr = scope.leader.communicate()
                fail(f"profile supervisor exited before completion barrier: rc={scope.leader.returncode}\n{stdout}\n{stderr}")
            if time.monotonic() >= deadline:
                terminate(scope.leader)
                fail("profile supervisor completion barrier timed out")
            time.sleep(supervision_poll())
        if completion.read_text(encoding="ascii") != completion_record:
            terminate(scope.leader)
            fail("profile supervisor completion barrier is noncanonical")
        scope.capture_completion()
        write_barrier(release, release_record)
        stdout, stderr = scope.leader.communicate(timeout=bounded_timeout(args, max(0.001, deadline - time.monotonic())))
    except BaseException:
        terminate(scope.leader)
        trial.stop()
        raise
    finally:
        stop.set()
        sampler.join(timeout=1)
        if sampler.is_alive():
            fail("2ms profile sampler did not terminate")
        if "sampler_error" in memory:
            fail(f"2ms profile sampler failed closed: {memory['sampler_error']}")
    measured = trial.stop()
    evidence = scope.finish()
    cleanup_ns = require_process_groups_gone([scope.leader], args.kill_grace)
    completed = [Completed(scope.argv, scope.leader.returncode, -scope.leader.returncode if scope.leader.returncode < 0 else 0, measured.elapsed_ns, stdout, stderr, **memory, start_ns=measured.start_ns, stop_ns=measured.stop_ns, scope_removed_ms=int(evidence["removed_within_ms"]), scope_memory_events_zero=int(evidence["memory_events_zero"]), scope_swap_peak_bytes=int(evidence["swap_peak_bytes"]), scope_pids_peak=int(evidence["pids_peak"]), scope_exact_membership_samples=int(evidence["exact_membership_samples"]), scope_member_identities=str(evidence["exact_member_identities"]), scope_descendants_clean=int(cleanup_ns <= args.kill_grace * 1_000_000_000))]
    require_success(completed, "profile guest supervisor")
    landlock_pattern = re.compile(r"^POLYASM_EPIPE_PROFILE_LANDLOCK v=1 abi=([1-9][0-9]*) rule_sha256=([0-9a-f]{64}) allowed_write=1 app_slice_cgroup_write_denied=1 own_scope_cgroup_write_denied=1 inherited_writable_cgroup_fds=0 terminal=pass$")
    landlock_markers = [match.groups() for line in (stdout + "\n" + stderr).splitlines() if (match := landlock_pattern.fullmatch(line))]
    expected_rule_hash = "9f876b70d54aeb94025599650f90ee799b1b40d007cd551210c6b6b04480200e"
    if len(landlock_markers) != 1 or int(landlock_markers[0][0]) < 1 or landlock_markers[0][1] != expected_rule_hash:
        fail(f"profile actual command tree lacks one canonical Landlock restriction marker: {landlock_markers}")
    if allowed_probe.read_text(encoding="ascii") != allowed_record:
        fail("profile actual command tree lacks exact allowlisted Landlock write evidence")
    completed[0].scope_landlock_restricted = 1
    observed = terminals(stdout + "\n" + stderr)
    validate_region_header(
        region,
        root.with_suffix(".header.bin"),
        observed,
        payload.stat().st_size,
        fold,
        expected_fold,
        region_bytes,
        chunk,
        capacity,
        capacity,
        "guest",
    )
    completion.unlink()
    release.unlink()
    ready.unlink()
    start.unlink()
    allowed_probe.unlink()
    region.unlink()
    return completed, observed


def execute_arm(args: argparse.Namespace, arm: str, payload: Path, invocation_root: Path, region_bytes: int, chunk: int, capacity: int, capability: int, timeout_ms: int, fold: str, expected_fold: int, expected_bytes: int, run_tag: int, cpus: PlacementCpus, profile_sampling: bool = False) -> tuple[int, int, int, int, str, list[Completed], list[Terminal]]:
    if profile_sampling:
        if arm != "guest":
            fail("profile sampling is restricted to the actual guest arm")
        completed, observed = run_profile_arm(args, payload, invocation_root, region_bytes, chunk, capacity, capability, timeout_ms, fold, expected_fold, cpus)
    elif arm in ("guest", "host"):
        completed, observed = run_epipe_arm(args, arm, payload, invocation_root.with_suffix(".region"), region_bytes, chunk, capacity, capability, timeout_ms, fold, expected_fold, cpus, profile_sampling)
    elif arm == "window":
        completed, observed = run_window_arm(args, payload, fold, chunk, capacity, run_tag, cpus)
    elif arm == "pipe":
        completed, observed = run_pipe_arm(args, payload, invocation_root, fold, chunk, capacity, run_tag, cpus)
    elif arm == "tcp":
        completed, observed = run_tcp_arm(args, payload, fold, chunk, capacity, run_tag, cpus)
    else:
        fail(f"unknown arm: {arm}")
    union = "\n".join(item.stdout + "\n" + item.stderr for item in completed)
    marker_lines = [line for line in union.splitlines() if line.startswith("EPIPE_TERMINAL") or line.startswith("POLYASM_EPIPE_TERMINAL")]
    expected_markers = 4 if arm == "tcp" else 2
    if len(marker_lines) != expected_markers or len(observed) != expected_markers:
        fail(f"{arm} has malformed/extra terminal markers: marker_lines={marker_lines!r} parsed={observed!r}")
    requested = chunk * capacity
    observed_tag, effective = validate_terminal_set(
        observed,
        arm,
        expected_bytes,
        fold,
        expected_fold,
        requested,
        module_digest(args.polyasm_module.read_bytes()) if arm == "guest" else None,
    )
    elapsed = max(item.elapsed_ns for item in completed)
    start_ns = min(item.start_ns for item in completed if item.start_ns)
    stop_ns = max(item.stop_ns for item in completed if item.stop_ns)
    if stop_ns <= start_ns or stop_ns - start_ns != elapsed:
        elapsed = stop_ns - start_ns
    return start_ns, stop_ns, elapsed, observed_tag, effective, completed, observed


def placement_cpus(contract: Mapping[str, str], placement: str) -> PlacementCpus:
    row = contract.get(f"placement_{placement}", "")
    match = re.fullmatch(r"base:([0-9,]+);producer:([0-9,]+);consumer:([0-9,]+)", row)
    if not match:
        fail(f"noncanonical placement row: {placement}={row!r}")
    values = PlacementCpus(*(tuple(int(value) for value in group.split(",")) for group in match.groups()))
    available = os.sched_getaffinity(0)
    if any(not set(group).issubset(available) for group in (values.base, values.producer, values.consumer)):
        fail(f"placement {placement} CPUs {values} are not all available in {sorted(available)}")
    return values


def exact_sign_flip(logs: Sequence[float]) -> tuple[float, int]:
    if not logs:
        fail("sign-flip input is empty")
    observed = abs(sum(logs))
    extreme = 0
    combinations = 1 << len(logs)
    for mask in range(combinations):
        candidate = sum(value if mask & (1 << index) else -value for index, value in enumerate(logs))
        if abs(candidate) >= observed - 1e-15:
            extreme += 1
    return extreme / combinations, combinations


def holm(values: Sequence[float]) -> list[float]:
    order = sorted(range(len(values)), key=lambda index: values[index])
    adjusted = [0.0] * len(values)
    previous = 0.0
    for rank, index in enumerate(order):
        value = min(1.0, values[index] * (len(values) - rank))
        previous = max(previous, value)
        adjusted[index] = previous
    return adjusted


def student_critical_975(degrees: int) -> float:
    table = {1: 12.7062047364, 2: 4.30265272975, 3: 3.18244630528, 4: 2.7764451052, 5: 2.57058183564, 6: 2.44691185114, 7: 2.36462425101, 8: 2.30600413503, 9: 2.2621571628, 10: 2.22813885196, 11: 2.20098516008, 12: 2.17881282966, 13: 2.16036865646, 14: 2.14478668792, 15: 2.13144954556, 16: 2.11990529922, 17: 2.10981557783, 18: 2.10092204024, 19: 2.09302405441, 20: 2.08596344727, 21: 2.07961384473, 22: 2.0738730679, 23: 2.06865761042, 24: 2.06389856163, 25: 2.05953855275, 26: 2.05552943864, 27: 2.05183051648, 28: 2.0484071418, 29: 2.04522964213, 30: 2.0422724563}
    if degrees not in table:
        fail(f"unsupported exact Student-t degrees of freedom: {degrees}")
    return table[degrees]


def summarize(rows: Sequence[dict[str, object]], blocks: int, cell: str, require_assigned_significance: bool = True) -> list[dict[str, object]]:
    throughput: dict[tuple[int, str, str], float] = {}
    for block in range(1, blocks + 1):
        for fold in FOLDS:
            for arm in ARMS:
                samples = [row for row in rows if row["session"] == block and row["fold"] == fold and row["arm"] == arm and row["warmup"] == 0]
                if len(samples) != 5:
                    fail(f"{cell} block={block} fold={fold} arm={arm} has {len(samples)} measured trials, expected 5")
                elapsed = sum(int(row["elapsed_ns"]) for row in samples)
                count = sum(int(row["bytes"]) for row in samples)
                if elapsed <= 0 or count <= 0:
                    fail("nonpositive throughput input")
                throughput[(block, fold, arm)] = count * 1_000_000_000.0 / elapsed / 1_048_576.0
    summaries = []
    raw_p = []
    for fold in FOLDS:
        for control in ARMS[1:]:
            ratios = [throughput[(block, fold, "guest")] / throughput[(block, fold, control)] for block in range(1, blocks + 1)]
            logs = [math.log(value) for value in ratios]
            center = statistics.fmean(logs)
            half = student_critical_975(blocks - 1) * statistics.stdev(logs) / math.sqrt(blocks)
            p, draws = exact_sign_flip(logs)
            raw_p.append(p)
            summaries.append({"cell": cell, "fold": fold, "control": control, "replicate_blocks": blocks, "geometric_mean_ratio": math.exp(center), "pointwise_95_lower": math.exp(center - half), "pointwise_95_upper": math.exp(center + half), "sign_flip_method": "exact", "sign_flip_draws": draws, "raw_p": p, "min_ratio": min(ratios), "max_ratio": max(ratios)})
    for row, adjusted in zip(summaries, holm(raw_p)):
        row["holm_p"] = adjusted
        assigned = row["control"] in ("pipe", "tcp")
        row["transport_confirmatory_cell"] = int(assigned)
        row["transport_confirmatory_cell_pass"] = int(assigned and float(row["pointwise_95_lower"]) > 1.0 and adjusted < 0.05)
    confirmatory = [row for row in summaries if row["transport_confirmatory_cell"]]
    if require_assigned_significance and (not confirmatory or not all(row["transport_confirmatory_cell_pass"] for row in confirmatory)):
        fail(f"{cell} protected-contract assigned pipe/TCP significance criterion failed")
    return summaries


def write_csv(path: Path, fieldnames: Sequence[str], rows: Iterable[Mapping[str, object]]) -> None:
    with path.open("x", encoding="utf-8", newline="") as stream:
        output = csv.DictWriter(stream, fieldnames=fieldnames, lineterminator="\n", extrasaction="raise")
        output.writeheader()
        for row in rows:
            output.writerow(row)
        stream.flush()
        os.fsync(stream.fileno())


def primary_cells(contract: Mapping[str, str]) -> list[tuple[str, str, int, int, PlacementCpus]]:
    placements = contract["placements"].split(",")
    schedules = [int(value) for value in contract["schedule_seeds"].split(",")]
    inputs = [int(value) for value in contract["input_seeds"].split(",")]
    if len(placements) != 2 or len(schedules) != 2 or len(inputs) != 2:
        fail("primary contract must expose exactly two placements and two paired seeds")
    return [(f"{placement}-seed-{index + 1}", placement, schedules[index], inputs[index], placement_cpus(contract, placement)) for placement in placements for index in range(2)]


def run_scheduled_cell(args: argparse.Namespace, cell: str, placement: str, schedule_seed: int, input_seed: int, cpus: PlacementCpus, payload: Path, payload_sha: str, folds: Mapping[str, int], *, stream_bytes: int, region_bytes: int, chunk: int, capacity: int, capability: int, timeout_ms: int, blocks: int, repetitions: int, warmups: int, logs: Path, require_assigned_significance: bool = True) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    schedule = primary_schedule(blocks, repetitions, warmups, schedule_seed)
    expected_schedule_rows = blocks * len(FOLDS) * (repetitions + warmups)
    if len(schedule) != expected_schedule_rows:
        fail(f"{cell} schedule cardinality {len(schedule)} != {expected_schedule_rows}")
    rows: list[dict[str, object]] = []
    tags: set[int] = set()
    for row in schedule:
        for offset in range(len(ARMS)):
            require_active_cell_time(args)
            position = offset + 1
            arm = row.order[(row.rotation + offset) % len(ARMS)]
            label = f"b{row.block}.o{row.outer}.t{row.trial}.w{int(row.warmup)}.{row.fold}.p{position}.{arm}"
            tag = derive_run_tag(schedule_seed, payload_sha, label)
            if tag in tags:
                fail(f"derived run-tag collision: {cell}/{label}/{tag}")
            tags.add(tag)
            invocation_root = logs / f"{cell}.{label}"
            start, stop, elapsed, observed_tag, effective, completed, observed = execute_arm(args, arm, payload, invocation_root, region_bytes, chunk, capacity, capability, timeout_ms, row.fold, folds[row.fold], stream_bytes, tag, cpus)
            log_path = invocation_root.with_suffix(".log")
            write_log(log_path, completed)
            requested = chunk * capacity if arm in ("window", "pipe", "tcp") else ""
            terminal_count = 4 if arm == "tcp" else 2
            oracle = f"driver-compared-structured-terminals:run={observed_tag};bytes={stream_bytes};fold={row.fold}={folds[row.fold]};records={terminal_count}"
            rows.append({"cell": cell, "placement": placement, "base_cpus": "|".join(map(str, cpus.base)), "producer_cpus": "|".join(map(str, cpus.producer)), "consumer_cpus": "|".join(map(str, cpus.consumer)), "schedule_seed": schedule_seed, "input_seed": input_seed, "session": row.block, "trial": row.trial, "warmup": int(row.warmup), "payload_sha256": payload_sha, "fold": row.fold, "rotation": row.rotation, "position": position, "arm": arm, "start_ns": start, "stop_ns": stop, "elapsed_ns": elapsed, "bytes": stream_bytes, "status": "ok", "rc": 0, "outer_trial": row.outer, "signal": 0, "oracle": oracle, "expected_fold": f"0x{folds[row.fold]:016x}", "buffer_requested_bytes": requested, "buffer_effective_bytes": effective, "log": str(log_path), "run_tag": observed_tag})
    expected_trials = expected_schedule_rows * len(ARMS)
    if len(rows) != expected_trials:
        fail(f"{cell} raw rows {len(rows)} != {expected_trials}")
    return rows, summarize(rows, blocks, cell, require_assigned_significance)


def run_primary(args: argparse.Namespace, contract: Mapping[str, str], output: Path, work: Path) -> dict[str, object]:
    logs = output / "primary.logs"
    logs.mkdir()
    payloads: dict[int, tuple[Path, str, dict[str, int]]] = {}
    all_rows: list[dict[str, object]] = []
    all_summary: list[dict[str, object]] = []
    for cell, placement, schedule_seed, input_seed, cpus in primary_cells(contract):
        if input_seed not in payloads:
            payload = work / f"primary-{input_seed}.payload"
            payload_sha, folds = generate_payload(payload, int(contract["stream_bytes"]), input_seed)
            if folds != PRIMARY_FOLDS.get(input_seed):
                fail(f"sealed primary fold constants differ for input seed {input_seed}: {folds}")
            require_payload_oracle(payload, payload_sha, folds, int(contract["stream_bytes"]))
            freeze_payload(args, payload, payload_sha)
            payloads[input_seed] = payload, payload_sha, folds
        payload, payload_sha, folds = payloads[input_seed]
        rows, summary = run_scheduled_cell(args, cell, placement, schedule_seed, input_seed, cpus, payload, payload_sha, folds, stream_bytes=int(contract["stream_bytes"]), region_bytes=int(contract["region_bytes"]), chunk=int(contract["chunk_bytes"]), capacity=int(contract["ring_capacity"]), capability=int(contract["capability"]), timeout_ms=int(contract["peer_timeout_ms"]), blocks=int(contract["blocks"]), repetitions=int(contract["repetitions"]), warmups=int(contract["warmups"]), logs=logs)
        all_rows.extend(rows)
        all_summary.extend(summary)
    if len(all_rows) != 2880:
        fail(f"primary total rows {len(all_rows)} != 2880")
    write_csv(output / "primary.csv", PRIMARY_HEADER, all_rows)
    summary_fields = tuple(all_summary[0])
    write_csv(output / "primary.summary.csv", summary_fields, all_summary)
    return {"cells": 4, "raw_rows": len(all_rows), "summary_rows": len(all_summary), "status": "pass"}


def capability_cases(region_bytes: int, chunk: int, capacity: int, pool: int, capability: int, timeout_ms: int, fold: str) -> list[dict[str, object]]:
    common = f"offset=0 size={region_bytes} chunk-size={chunk} ring-capacity={capacity} pool-min-chunks={pool} timeout-ms={timeout_ms} fold={fold} ! noop"
    return [
        {"case": "unknown_capability", "kind": "NotFound", "reason": "capability_not_found", "stage": "capability_lookup", "command": f"regionsrc capability={capability + 1} {common}"},
        {"case": "extent_exceeded", "kind": "InvalidInput", "reason": "extent_exceeds_grant", "stage": "capability_window", "command": f"regionsrc capability={capability} offset=0 size={region_bytes + 1} chunk-size={chunk} ring-capacity={capacity} pool-min-chunks={pool} timeout-ms={timeout_ms} fold={fold} ! noop"},
        {"case": "raw_filesrc_denied", "kind": "NotFound", "reason": "builder_not_installed", "stage": "graph_builder", "command": "filesrc path=ambient-host-path ! noop"},
        {"case": "unknown_element", "kind": "NotFound", "reason": "builder_not_installed", "stage": "graph_builder", "command": "v24-unknown-element ! noop"},
        {"case": "malformed_command", "kind": "InvalidInput", "reason": "malformed_command", "stage": "command_parser", "command": f"regionsrc capability={capability} offset='unterminated"},
        {"case": "reference_syntax", "kind": "InvalidInput", "reason": "reference_unsupported", "stage": "graph_builder", "command": "noop."},
        {"case": "zero_size", "kind": "InvalidInput", "reason": "zero_extent", "stage": "capability_window", "command": f"regionsrc capability={capability} offset=0 size=0 chunk-size={chunk} ring-capacity={capacity} pool-min-chunks={pool} timeout-ms={timeout_ms} fold={fold} ! noop"},
        {"case": "relative_offset_overflow", "kind": "InvalidInput", "reason": "relative_extent_overflow", "stage": "capability_window", "command": f"regionsrc capability={capability} offset={MASK64} size=1 chunk-size={chunk} ring-capacity={capacity} pool-min-chunks={pool} timeout-ms={timeout_ms} fold={fold} ! noop"},
        {"case": "wait_budget_exceeded", "kind": "PermissionDenied", "reason": "wait_exceeds_grant", "stage": "capability_policy", "command": f"regionsrc capability={capability} offset=0 size={region_bytes} chunk-size={chunk} ring-capacity={capacity} pool-min-chunks={pool} timeout-ms={timeout_ms + 1} fold={fold} ! noop"},
        {"case": "command_byte_budget", "kind": "InvalidInput", "reason": "command_bytes_exceed_policy", "stage": "resource_admission", "command": "noop", "POLYASM_EPIPE_MAX_COMMAND_BYTES": "3"},
        {"case": "parsed_node_budget", "kind": "InvalidInput", "reason": "parsed_nodes_exceed_policy", "stage": "resource_admission", "command": "noop ! noop", "POLYASM_EPIPE_MAX_PARSED_NODES": "1"},
        {"case": "queue_entry_budget", "kind": "InvalidInput", "reason": "queue_entries_exceed_policy", "stage": "resource_admission", "command": "noop ! noop", "POLYASM_EPIPE_MAX_QUEUE_ENTRIES": "1"},
        {"case": "truncated_backing", "kind": "InvalidInput", "reason": "backing_map_rejected", "stage": "backing_map", "command": f"regionsrc capability={capability} {common}", "truncated": True},
    ]


REJECTION = re.compile(r"^POLYASM_EPIPE_REJECTION v=1 case=([^ ]+) kind=([^ ]+) reason=([^ ]+) stage=([^ ]+) producer_started=false payload_completed=false terminal=rejected$")


def run_capability(args: argparse.Namespace, output: Path, work: Path) -> dict[str, object]:
    stream_bytes = 16 << 20
    region_bytes = 16 << 20
    chunk = 64 << 10
    capacity = region_bytes // chunk
    pool = 8
    capability = 24
    timeout_ms = 10_000
    fold = "crc32c"
    payload = work / "capability.payload"
    payload_sha, folds = generate_payload(payload, stream_bytes, 0x24E91F5AC6D370B1)
    if folds["crc32c"] != CAPABILITY_CRC32C:
        fail(f"sealed capability CRC32C differs: 0x{folds['crc32c']:08x} != 0x{CAPABILITY_CRC32C:08x}")
    require_payload_oracle(payload, payload_sha, folds, stream_bytes)
    freeze_payload(args, payload, payload_sha)
    logs = output / "capability.logs"
    logs.mkdir()
    region = work / "capability-positive.region"
    with region.open("xb") as stream:
        stream.truncate(region_bytes)
    common = ["--path", str(region), "--size", str(region_bytes), "--chunk-size", str(chunk), "--ring-capacity", str(capacity), "--pool-min-chunks", str(pool), "--timeout-ms", str(timeout_ms), "--fold", fold]
    producer_argv = [str(args.runner), "produce", "--input", str(payload), *common]
    adapter_env = {"POLYASM_EPIPE_EXACT_MODE": "consume", "POLYASM_EPIPE_GUEST_MODULE": str(args.polyasm_module), "POLYASM_EPIPE_REGION": str(region), "POLYASM_EPIPE_CAPABILITY": str(capability), "POLYASM_EPIPE_REGION_BYTES": str(region_bytes), "POLYASM_EPIPE_CHUNK_BYTES": str(chunk), "POLYASM_EPIPE_RING_CAPACITY": str(capacity), "POLYASM_EPIPE_POOL_MIN_CHUNKS": str(pool), "POLYASM_EPIPE_TIMEOUT_MS": str(timeout_ms), "POLYASM_EPIPE_EXPECTED_BYTES": str(stream_bytes), "POLYASM_EPIPE_EXPECTED_FOLD_VALUE": str(folds[fold]), "POLYASM_EPIPE_FOLD": fold}
    producer_env = child_environment()
    consumer_env = child_environment(adapter_env)
    trial = DynstatTrial(args, "capability-positive")
    producer: subprocess.Popen[str] | None = None
    consumer: subprocess.Popen[str] | None = None
    try:
        producer = subprocess.Popen(producer_argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=producer_env, preexec_fn=affinity(()))
        consumer = subprocess.Popen([str(args.adapter)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=consumer_env, preexec_fn=affinity(()))
        consumer_stdout, consumer_stderr = consumer.communicate(timeout=bounded_timeout(args, args.arm_timeout))
        if consumer.returncode != 0:
            terminate(producer)
        producer_stdout, producer_stderr = producer.communicate(timeout=bounded_timeout(args, args.arm_timeout))
    except BaseException:
        if consumer is not None:
            terminate(consumer)
        if producer is not None:
            terminate(producer)
        trial.stop()
        raise
    measured = trial.stop()
    assert producer is not None and consumer is not None
    positive = [Completed(tuple(producer_argv), producer.returncode, -producer.returncode if producer.returncode < 0 else 0, measured.elapsed_ns, producer_stdout, producer_stderr, start_ns=measured.start_ns, stop_ns=measured.stop_ns), Completed((str(args.adapter),), consumer.returncode, -consumer.returncode if consumer.returncode < 0 else 0, measured.elapsed_ns, consumer_stdout, consumer_stderr, start_ns=measured.start_ns, stop_ns=measured.stop_ns)]
    require_process_groups_gone([producer, consumer], args.kill_grace)
    require_success(positive, "capability positive")
    found = terminals("\n".join(item.stdout + "\n" + item.stderr for item in positive))
    validate_terminal_set(
        found,
        "guest",
        stream_bytes,
        fold,
        folds[fold],
        chunk * capacity,
        module_digest(args.polyasm_module.read_bytes()),
    )
    validate_region_header(
        region,
        logs / "valid.header.bin",
        found,
        stream_bytes,
        fold,
        folds[fold],
        region_bytes,
        chunk,
        capacity,
        pool,
        "guest",
    )
    positive_log = logs / "valid.log"
    write_log(positive_log, positive)
    region.unlink()
    rows: list[dict[str, object]] = [{"case": "valid_capability", "command": "producer+PolyASM guest", "mutation": "none", "expected_kind": "Success", "expected_reason": "", "expected_stage": "", "observed_kind": "Success", "observed_reason": "", "observed_stage": "", "ordinary_exit": 1, "rc": 0, "success_markers": 2, "rejection_markers": 0, "producer_started": 1, "backing": "full", "result": "pass", "log": str(positive_log)}]
    cases = capability_cases(region_bytes, chunk, capacity, pool, capability, timeout_ms, fold)
    if len(cases) != 13:
        fail("capability negative case table is not exactly 13 rows")
    for specification in cases:
        case = str(specification["case"])
        region = work / f"capability-{case}.region"
        with region.open("xb") as stream:
            stream.truncate(region_bytes - 1 if specification.get("truncated") else region_bytes)
        environment = {"POLYASM_EPIPE_EXACT_MODE": "diagnostic", "POLYASM_EPIPE_DIAGNOSTIC_CASE": case, "POLYASM_EPIPE_DIAGNOSTIC_COMMAND": str(specification["command"]), "POLYASM_EPIPE_EXPECTED_ERROR_KIND": str(specification["kind"]), "POLYASM_EPIPE_EXPECTED_REJECTION_REASON": str(specification["reason"]), "POLYASM_EPIPE_EXPECTED_REJECTION_STAGE": str(specification["stage"]), "POLYASM_EPIPE_REGION": str(region), "POLYASM_EPIPE_CAPABILITY": str(capability), "POLYASM_EPIPE_REGION_BYTES": str(region_bytes), "POLYASM_EPIPE_TIMEOUT_MS": str(timeout_ms)}
        for key in ("POLYASM_EPIPE_MAX_COMMAND_BYTES", "POLYASM_EPIPE_MAX_PARSED_NODES", "POLYASM_EPIPE_MAX_QUEUE_ENTRIES"):
            if key in specification:
                environment[key] = str(specification[key])
        completed = run([str(args.adapter)], bounded_timeout(args, args.arm_timeout), (), env=environment)
        region.unlink()
        success = terminals(completed.stdout + "\n" + completed.stderr)
        stdout_rejections = [match.groups() for line in completed.stdout.splitlines() if (match := REJECTION.fullmatch(line))]
        stderr_rejections = [match.groups() for line in completed.stderr.splitlines() if (match := REJECTION.fullmatch(line))]
        raw_success_markers = sum(line.startswith(("EPIPE_TERMINAL", "POLYASM_EPIPE_TERMINAL")) for line in (completed.stdout + "\n" + completed.stderr).splitlines())
        raw_rejection_markers = sum(line.startswith("POLYASM_EPIPE_REJECTION") for line in (completed.stdout + "\n" + completed.stderr).splitlines())
        expected_record = (case, str(specification["kind"]), str(specification["reason"]), str(specification["stage"]))
        error_lines = [line for line in completed.stderr.splitlines() if line.startswith("Error:")]
        expected_error = f"Error: Error {{ kind: {specification['kind']} }}"
        rejection_index = next((index for index, line in enumerate(completed.stderr.splitlines()) if REJECTION.fullmatch(line)), -1)
        stderr_lines = completed.stderr.splitlines()
        if completed.rc != 2 or completed.signal != 0 or success or raw_success_markers != 0 or raw_rejection_markers != 1 or stdout_rejections or stderr_rejections != [expected_record] or error_lines != [expected_error] or rejection_index != 0 or len(stderr_lines) != 2 or stderr_lines[1] != expected_error:
            fail(f"capability negative {case} violated ordinary-exit/marker oracle: rc={completed.rc} signal={completed.signal} success={success} stdout_rejections={stdout_rejections} stderr_rejections={stderr_rejections}\n{completed.stdout}\n{completed.stderr}")
        log = logs / f"{case}.log"
        write_log(log, [completed])
        mutation = next((key + "=" + str(specification[key]) for key in specification if key.startswith("POLYASM_EPIPE_MAX_")), "truncated" if specification.get("truncated") else "none")
        rows.append({"case": case, "command": specification["command"], "mutation": mutation, "expected_kind": specification["kind"], "expected_reason": specification["reason"], "expected_stage": specification["stage"], "observed_kind": expected_record[1], "observed_reason": expected_record[2], "observed_stage": expected_record[3], "ordinary_exit": 1, "rc": completed.rc, "success_markers": 0, "rejection_markers": 1, "producer_started": 0, "backing": "truncated" if specification.get("truncated") else "full", "result": "pass", "log": str(log)})
    if len(rows) != 14:
        fail(f"capability total rows {len(rows)} != 14")
    write_csv(output / "capability.csv", tuple(rows[0]), rows)
    return {"positive_rows": 1, "negative_rows": 13, "status": "pass", "payload_sha256": payload_sha}


def profile_schedule(blocks: int, folds: Sequence[str], streams: Sequence[int], seed: int) -> list[tuple[int, str, int, int]]:
    rng = SplitMix64(seed)
    rows = []
    for block in range(1, blocks + 1):
        for fold in folds:
            order = list(streams)
            rng.shuffle_auxiliary(order)
            rows.extend((block, fold, position + 1, stream_bytes) for position, stream_bytes in enumerate(order))
    return rows


def cgroup_snapshot() -> tuple[str, int, int, tuple[int, ...]]:
    lines = Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines()
    unified = [line.split("::", 1)[1] for line in lines if line.startswith("0::")]
    if len(unified) != 1:
        fail(f"process lacks one unified cgroup record: {lines}")
    directory = Path("/sys/fs/cgroup") / unified[0].lstrip("/")
    current = int((directory / "memory.current").read_text(encoding="ascii").strip())
    peak = int((directory / "memory.peak").read_text(encoding="ascii").strip())
    members = tuple(sorted(int(line) for line in (directory / "cgroup.procs").read_text(encoding="ascii").splitlines()))
    return str(directory), current, peak, members


def run_memory_control(args: argparse.Namespace, contract: Mapping[str, str], output: Path) -> dict[str, object]:
    requested = int(contract["profile_memory_control_bytes"])
    hold = int(contract["profile_memory_control_hold_ms"]) / 1000.0
    members_required = int(contract["profile_memory_control_min_split_members"])
    code = r'''import os,sys,time
each=int(sys.argv[1]); members=int(sys.argv[2]); hold=float(sys.argv[3]); ready=sys.argv[4]; start=sys.argv[5]; completion=sys.argv[6]; release=sys.argv[7]; token=sys.argv[8]
fd=os.open(ready,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
os.write(fd,f"POLYASM_EPIPE_PROFILE_READY v=1 token={token} terminal=ready\n".encode()); os.fsync(fd); os.close(fd)
while not os.path.exists(start): time.sleep(.002)
children=[]
for _ in range(members):
 pid=os.fork()
 if pid == 0:
  value=bytearray(each)
  if each: value[::4096]=b'x'*len(value[::4096])
  while not os.path.exists(release): time.sleep(.002)
  raise SystemExit(0)
 children.append(pid)
time.sleep(hold)
fd=os.open(completion,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600)
os.write(fd,f"POLYASM_EPIPE_PROFILE_COMPLETION v=1 token={token} terminal=ready\n".encode()); os.fsync(fd); os.close(fd)
while not os.path.exists(release): time.sleep(.002)
for pid in children: os.waitpid(pid,0)
'''
    def execute(label: str, members: int, allocated: int) -> dict[str, object]:
        require_active_cell_time(args)
        each = 0 if members == 0 else allocated // members
        root = output / f"auxiliary.memory-control.{label}"
        completion = root.with_suffix(".completion")
        release = root.with_suffix(".release")
        ready = root.with_suffix(".ready")
        start = root.with_suffix(".start")
        token = hashlib.sha256(
            f"memory-control-v2\n{label}\n{allocated}\n{members}\n".encode()
        ).hexdigest()
        records = {
            completion: f"POLYASM_EPIPE_PROFILE_COMPLETION v=1 token={token} terminal=ready\n",
            release: f"POLYASM_EPIPE_PROFILE_RELEASE v=1 token={token} terminal=release\n",
            ready: f"POLYASM_EPIPE_PROFILE_READY v=1 token={token} terminal=ready\n",
            start: f"POLYASM_EPIPE_PROFILE_START v=1 token={token} terminal=start\n",
        }
        command = [sys.executable, "-c", code, str(each), str(members), str(hold), str(ready), str(start), str(completion), str(release), token]
        scope = ProfileScope(args.systemd_run, command, {}, (), args.readiness_timeout, args.profile_cleanup_timeout, output.resolve(strict=True), members + 1)
        memory: dict[str, object] = {}
        stop = threading.Event()
        sampler = threading.Thread(target=sample_process_tree, args=([scope.leader], stop, args.profile_sample_interval, memory, scope), daemon=True)
        sampler.start()
        stdout = stderr = ""
        try:
            deadline = time.monotonic() + bounded_timeout(args, args.readiness_timeout)
            while not ready.is_file() and time.monotonic() < deadline and scope.leader.poll() is None:
                time.sleep(supervision_poll())
            if not ready.is_file() or ready.read_text(encoding="ascii") != records[ready]:
                fail(f"memory control {label} lacks readiness barrier")
            write_barrier(start, records[start])
            deadline = time.monotonic() + bounded_timeout(args, max(hold, args.readiness_timeout))
            while not completion.is_file() and time.monotonic() < deadline and scope.leader.poll() is None:
                time.sleep(supervision_poll())
            if not completion.is_file() or completion.read_text(encoding="ascii") != records[completion]:
                fail(f"memory control {label} lacks completion barrier")
            scope.capture_completion()
            write_barrier(release, records[release])
            stdout, stderr = scope.leader.communicate(timeout=bounded_timeout(args, args.arm_timeout))
        finally:
            stop.set()
            sampler.join(timeout=1)
            if scope.leader.poll() is None:
                terminate(scope.leader)
        if "sampler_error" in memory or sampler.is_alive() or scope.leader.returncode != 0:
            fail(f"memory control {label} failed: memory={memory!r} rc={scope.leader.returncode}\n{stdout}\n{stderr}")
        evidence = scope.finish()
        result = {"control": label, "requested_bytes": allocated, "child_allocations": members, "peak_rss_bytes": int(memory["peak_rss_kib"]) * 1024, "cgroup_peak_bytes": int(memory["peak_cgroup_bytes"]), "exact_membership_samples": evidence["exact_membership_samples"], "pids_peak": evidence["pids_peak"], "swap_peak_bytes": evidence["swap_peak_bytes"], "removed_within_ms": evidence["removed_within_ms"]}
        for path in records:
            path.unlink()
        return result

    rows = [
        execute("baseline", 0, 0),
        execute("single", 1, requested),
        execute("split", members_required, requested),
    ]
    baseline = rows[0]
    minimum = float(contract["profile_memory_control_min_delta_ratio"])
    for row in rows[1:]:
        rss_delta = max(0, int(row["peak_rss_bytes"]) - int(baseline["peak_rss_bytes"]))
        cgroup_delta = max(0, int(row["cgroup_peak_bytes"]) - int(baseline["cgroup_peak_bytes"]))
        row["baseline_rss_bytes"] = baseline["peak_rss_bytes"]
        row["baseline_cgroup_bytes"] = baseline["cgroup_peak_bytes"]
        row["rss_delta_ratio"] = f"{rss_delta / requested:.9f}"
        row["cgroup_delta_ratio"] = f"{cgroup_delta / requested:.9f}"
        row["result"] = "pass" if rss_delta / requested >= minimum and cgroup_delta / requested >= minimum else "fail"
    baseline.update({"baseline_rss_bytes": baseline["peak_rss_bytes"], "baseline_cgroup_bytes": baseline["cgroup_peak_bytes"], "rss_delta_ratio": "0.000000000", "cgroup_delta_ratio": "0.000000000", "result": "pass"})
    if any(row["result"] != "pass" for row in rows) or int(rows[2]["pids_peak"]) < members_required + 1:
        fail(f"profile baseline/single/split memory control failed: {rows!r}")
    write_csv(output / "auxiliary.memory-control.csv", tuple(rows[0]), rows)
    return {"result": "pass", "arms": 3, "baseline_adjusted": 1}


def run_landlock_control(contract: Mapping[str, str], output: Path) -> dict[str, object]:
    write_root = output / "landlock-write-root"
    write_root.mkdir()
    script = r'''
import ctypes,errno,json,os,sys
SYS_CREATE=444; SYS_ADD=445; SYS_RESTRICT=446
WRITE=1<<1; VERSION=1
libc=ctypes.CDLL(None,use_errno=True)
class Ruleset(ctypes.Structure): _fields_=[("handled_access_fs",ctypes.c_uint64)]
class Beneath(ctypes.Structure): _fields_=[("allowed_access",ctypes.c_uint64),("parent_fd",ctypes.c_int)]
abi=libc.syscall(SYS_CREATE,0,0,VERSION)
if abi < 1: raise SystemExit(70)
attr=Ruleset(WRITE); fd=libc.syscall(SYS_CREATE,ctypes.byref(attr),ctypes.sizeof(attr),0)
if fd < 0: raise SystemExit(71)
root=os.open(sys.argv[1],os.O_PATH|os.O_CLOEXEC); rule=Beneath(WRITE,root)
if libc.syscall(SYS_ADD,fd,1,ctypes.byref(rule),0) != 0: raise SystemExit(72)
if libc.prctl(38,1,0,0,0) != 0 or libc.syscall(SYS_RESTRICT,fd,0) != 0: raise SystemExit(73)
os.close(root); os.close(fd)
allowed=False
try:
 p=os.path.join(sys.argv[1],"allowed"); open(p,"w").write("ok"); allowed=True
except OSError: pass
denied=[]
for p in sys.argv[2:]:
 try: fd=os.open(p,os.O_WRONLY); os.close(fd); denied.append(False)
 except OSError as e: denied.append(e.errno in (errno.EACCES,errno.EPERM))
print(json.dumps({"abi":abi,"allowed":allowed,"denied":denied},sort_keys=True))
raise SystemExit(0 if allowed and all(denied) else 74)
'''
    cgroup_path, _, _, _ = cgroup_snapshot()
    candidates = [Path("/sys/fs/cgroup/cgroup.procs"), Path(cgroup_path) / "cgroup.procs"]
    completed = run([sys.executable, "-c", script, str(write_root), *(str(path) for path in candidates)], 10, ())
    if completed.rc != 0 or completed.signal:
        fail(f"Landlock control failed: rc={completed.rc}\n{completed.stdout}\n{completed.stderr}")
    records = [json.loads(line) for line in completed.stdout.splitlines() if line.startswith("{")]
    if len(records) != 1:
        fail("Landlock control lacks one result record")
    observed = records[0]
    expected_rule = "landlock-v1;handled=write-file;allow=evidence-work-subtree,/dev/null;deny-by-absence=/sys/fs/cgroup;inherited-writable-cgroup-fds=zero"
    if observed["abi"] < int(contract["profile_landlock_min_abi"]) or observed["allowed"] is not True or observed["denied"] != [True, True] or hashlib.sha256(expected_rule.encode()).hexdigest() != contract["profile_landlock_rule_schema_sha256"]:
        fail(f"Landlock semantic control differs: {observed}")
    result = {"landlock_abi": observed["abi"], "minimum_abi": contract["profile_landlock_min_abi"], "handled_access": contract["profile_landlock_handled_access"], "rule_schema": expected_rule, "allowed_evidence_write": 1, "root_cgroup_write_denied": 1, "own_cgroup_write_denied": 1, "result": "pass"}
    write_csv(output / "auxiliary.landlock-control.csv", tuple(result), [result])
    return result


def require_profile_report(rows: Sequence[Mapping[str, object]], cleanup_ms: int) -> None:
    if len(rows) != 12:
        fail(f"profile report rows {len(rows)} != 12")
    for row in rows:
        if int(row["cgroup_exact_membership_samples"]) < 1 or int(row["cgroup_pids_peak"]) < 3 or int(row["cgroup_memory_events_zero"]) != 1 or int(row["cgroup_swap_events_zero"]) != 1 or int(row["cgroup_swap_peak_bytes"]) != 0 or int(row["cgroup_removed_within_ms"]) > cleanup_ms or int(row["actual_landlock_restricted"]) != 1 or int(row["descendants_clean"]) != 1:
            fail(f"profile exact scope/Landlock/lifecycle row failed: {row}")


def run_auxiliary_profile(args: argparse.Namespace, contract: Mapping[str, str], output: Path, work: Path) -> dict[str, object]:
    streams = [int(value) for value in contract["profile_streams"].split(",")]
    folds = contract["profile_folds"].split(",")
    schedule = profile_schedule(int(contract["profile_blocks"]), folds, streams, int(contract["profile_seed"]))
    if len(schedule) != 12:
        fail(f"auxiliary profile schedule rows {len(schedule)} != 12")
    base_cpus = tuple(int(value) for value in contract["cpus"].split(","))
    cpus = PlacementCpus(base_cpus, (base_cpus[0],), (base_cpus[-1],))
    if not set(base_cpus).issubset(os.sched_getaffinity(0)):
        fail(f"auxiliary CPUs unavailable: {cpus}")
    payloads: dict[int, tuple[Path, str, dict[str, int]]] = {}
    for index, size in enumerate(streams):
        path = work / f"profile-{size}.payload"
        declared_seed = int(contract["payload_seed"]) ^ index
        sha, values, effective_seed = generate_auxiliary_payload(
            path, size, declared_seed
        )
        require_payload_oracle(path, sha, values, size)
        freeze_payload(args, path, sha)
        payloads[size] = path, sha, values
        if effective_seed != (declared_seed ^ size) & MASK64:
            fail("auxiliary profile SplitMix64 seed derivation disagrees")
    rows = []
    residency_rows = []
    logs = output / "auxiliary.profile.logs"
    logs.mkdir()
    for index, (block, fold, position, size) in enumerate(schedule, 1):
        payload, payload_sha, values = payloads[size]
        root = logs / f"b{block}.{fold}.p{position}.s{size}"
        pinned = PinnedPayload(payload, payload_sha, values, size)
        start_ns, stop_ns, elapsed, tag, _, completed, _ = execute_arm(args, "guest", payload, root, int(contract["region_bytes"]), int(contract["chunk_bytes"]), int(contract["capacity"]), int(contract["capability"]), int(contract["peer_timeout_ms"]), fold, values[fold], size, index, cpus, profile_sampling=True)
        residency = pinned.finish()
        residency.update({"schedule_index": index, "block": block, "fold": fold, "position": position, "stream_bytes": size, "result": "pass"})
        residency_rows.append(residency)
        peak_rss = max(item.peak_rss_kib for item in completed)
        peak_cgroup = max(item.peak_cgroup_bytes for item in completed)
        memory_samples = max(item.memory_samples for item in completed)
        scope_max_members = max(item.scope_max_members for item in completed)
        if memory_samples < 1:
            fail("profile command tree lacks a 2ms memory sample")
        if scope_max_members < int(contract["profile_memory_control_min_split_members"]):
            fail(f"profile direct cgroup membership never contained keeper+two peers: {scope_max_members}")
        log = root.with_suffix(".log")
        write_log(log, completed)
        rows.append({"evidence_scope": "resource_only_actual_guest_command_tree", "block": block, "fold": fold, "rotation": 0, "position": position, "arm": "guest", "stream_bytes": size, "start_ns": start_ns, "stop_ns": stop_ns, "elapsed_ns": elapsed, "observed_bytes": size, "run_tag": tag, "expected_fold_value": values[fold], "payload_sha256": payload_sha, "max_rss_kib": peak_rss, "cgroup_peak_bytes": peak_cgroup, "memory_sample_interval_ms": 2, "memory_samples": memory_samples, "cgroup_max_direct_members": scope_max_members, "cgroup_exact_membership_samples": completed[0].scope_exact_membership_samples, "cgroup_member_pid_start_ticks": completed[0].scope_member_identities, "cgroup_pids_peak": completed[0].scope_pids_peak, "cgroup_removed_within_ms": completed[0].scope_removed_ms, "cgroup_memory_events_zero": completed[0].scope_memory_events_zero, "cgroup_swap_events_zero": 1, "cgroup_swap_peak_bytes": completed[0].scope_swap_peak_bytes, "actual_landlock_restricted": completed[0].scope_landlock_restricted, "descendants_clean": completed[0].scope_descendants_clean, "status": "ok", "rc": 0, "log": str(log)})
        if sha256_file(payload) != payload_sha:
            fail("profile payload changed during execution")
    write_csv(output / "auxiliary.profile.csv", tuple(rows[0]), rows)
    write_csv(output / "auxiliary.profile-residency.csv", tuple(residency_rows[0]), residency_rows)
    require_profile_report(rows, int(contract["profile_cgroup_cleanup_timeout_ms"]))
    expected_samples = int(contract["profile_blocks"]) * len(folds)
    scaling = []
    for metric, field, scale, slope_limit, ratio_limit in (
        ("rss", "max_rss_kib", 1024, float(contract["profile_max_rss_slope"]), float(contract["profile_max_largest_rss_ratio"])),
        ("cgroup", "cgroup_peak_bytes", 1, float(contract["profile_max_cgroup_slope"]), float(contract["profile_max_largest_cgroup_ratio"])),
    ):
        observations = {size: [int(row[field]) * scale for row in rows if int(row["stream_bytes"]) == size] for size in streams}
        largest = streams[-1]
        largest_ratio = max(observations[largest]) / largest
        slopes = []
        for left_index, left in enumerate(streams):
            for right in streams[left_index + 1:]:
                slopes.append(max(0, max(observations[right]) - min(observations[left])) / (right - left))
        max_slope = max(slopes)
        passed = all(len(values) == expected_samples for values in observations.values()) and max_slope < slope_limit and largest_ratio < ratio_limit
        record = {"metric": metric, "expected_samples_per_size": expected_samples, "observed_samples": ";".join(f"{size}:{len(observations[size])}" for size in streams), "conservative_max_pair_slope_bytes_per_byte": max_slope, "max_allowed_pair_slope": slope_limit, "largest_stream_bytes": largest, "largest_resource_bytes": max(observations[largest]), "largest_resource_to_stream_ratio": largest_ratio, "max_allowed_largest_ratio": ratio_limit, "result": "pass" if passed else "fail"}
        scaling.append(record)
        if not passed:
            fail(f"profile {metric} resource proposition failed: {record}")
    write_csv(output / "auxiliary.profile-scaling.csv", tuple(scaling[0]), scaling)
    memory = run_memory_control(args, contract, output)
    landlock = run_landlock_control(contract, output)
    return {"scheduled_rows": len(rows), "rss_scaling": "pass", "cgroup_scaling": "pass", "direct_membership": "pass", "minimum_exact_membership_samples": min(int(row["cgroup_exact_membership_samples"]) for row in rows), "minimum_pids_peak": min(int(row["cgroup_pids_peak"]) for row in rows), "memory_events_zero_rows": sum(int(row["cgroup_memory_events_zero"]) for row in rows), "swap_events_zero_rows": sum(int(row["cgroup_swap_events_zero"]) for row in rows), "swap_peak_zero_rows": sum(int(row["cgroup_swap_peak_bytes"]) == 0 for row in rows), "cleanup_within_1000ms_rows": sum(int(row["cgroup_removed_within_ms"]) <= 1000 for row in rows), "actual_landlock_restricted_rows": sum(int(row["actual_landlock_restricted"]) for row in rows), "descendants_clean_rows": sum(int(row["descendants_clean"]) for row in rows), "memory_control": memory["result"], "landlock_control": landlock["result"], "status": "pass"}


def futex_counts(path: Path) -> tuple[int, int, int]:
    waits = successful = wakes = 0
    pending: dict[str, tuple[str, bool]] = {}
    for line in path.read_text(encoding="utf-8", errors="strict").splitlines():
        if " " not in line:
            fail(f"futex trace line lacks a PID prefix: {line!r}")
        pid, body = line.split(" ", 1)
        if not pid.isdecimal() or pid != str(int(pid)):
            fail(f"futex trace PID is noncanonical: {pid!r}")
        resumed = (
            "futex_waitv"
            if "<... futex_waitv resumed>" in body
            else "futex"
            if "<... futex resumed>" in body
            else None
        )
        if resumed is not None:
            if pid not in pending:
                fail(f"futex trace has orphan {resumed} resumption for PID {pid}")
            started, was_wait = pending.pop(pid)
            if started != resumed:
                fail(
                    f"futex trace syscall mismatch for PID {pid}: "
                    f"started={started} resumed={resumed}"
                )
            if was_wait and strace_returned_zero(body):
                successful += 1
            continue
        syscall = (
            "futex_waitv"
            if "futex_waitv(" in body
            else "futex"
            if "futex(" in body
            else None
        )
        if syscall is None:
            continue
        if pid in pending:
            fail(
                f"futex trace starts {syscall} before PID {pid} resumed"
            )
        is_wait = syscall == "futex_waitv" or "FUTEX_WAIT" in body
        is_wake = syscall == "futex" and "FUTEX_WAKE" in body
        waits += int(is_wait)
        wakes += int(is_wake)
        if "<unfinished ...>" in body:
            pending[pid] = syscall, is_wait
        elif is_wait and strace_returned_zero(body):
            successful += 1
    if pending:
        fail(f"futex trace ended with unfinished calls: {pending}")
    return waits, successful, wakes


def strace_returned_zero(body: str) -> bool:
    if "= " not in body:
        return False
    value = body.rsplit("= ", 1)[-1]
    return value == "0" or value.startswith("0 ")


def protocol_source_audit(repo: Path) -> dict[str, object]:
    mandatory = [repo / "contrib/demo-epipe-guest/src/lib.rs", repo / "contrib/demo-cxl-guest-runner/src/epipe_cxl.rs", repo / "contrib/demo-cxl-guest-runner/src/main.rs"]
    core = repo / "crates/wasm-direct-core/src/epipe"
    files = [regular_file(path) for path in mandatory]
    files.extend(sorted(path for path in core.rglob("*.rs") if path.is_file() and not path.is_symlink()))
    rows = []
    for path in files:
        source = path.read_text(encoding="utf-8")
        identifiers = rust_identifiers(source)
        locks = sum(token in {"Mutex", "RwLock", "Condvar", "parking_lot"} for token in identifiers)
        atomics = sum(token in {"AtomicBool", "AtomicI8", "AtomicI16", "AtomicI32", "AtomicI64", "AtomicIsize", "AtomicPtr", "AtomicU8", "AtomicU16", "AtomicU32", "AtomicU64", "AtomicUsize"} for token in identifiers)
        rows.append({"path": str(path), "lock_identifiers": locks, "atomic_identifiers": atomics, "sha256": sha256_file(path)})
    protocol = [row for row in rows if str(row["path"]).endswith("contrib/demo-epipe-guest/src/lib.rs") or str(row["path"]).endswith("contrib/demo-cxl-guest-runner/src/epipe_cxl.rs") or "crates/wasm-direct-core/src/epipe/" in str(row["path"])]
    locks = sum(int(row["lock_identifiers"]) for row in protocol)
    atomics = sum(int(row["atomic_identifiers"]) for row in protocol)
    core_count = sum("crates/wasm-direct-core/src/epipe/" in str(row["path"]) for row in protocol)
    if locks != 0 or atomics <= 0 or core_count <= 0:
        fail(f"mandatory guest/provider/core lock-free protocol source audit failed: locks={locks} atomics={atomics} core_files={core_count}")
    return {"rows": rows, "epipe_lock_identifiers": locks, "epipe_atomic_identifiers": atomics, "mandatory_protocol_files": 3, "wasm_direct_core_scope_files": core_count, "result": "pass"}


def rust_identifiers(source: str) -> list[str]:
    output: list[str] = []
    index = 0
    length = len(source)
    while index < length:
        if source.startswith("//", index):
            newline = source.find("\n", index + 2)
            index = length if newline < 0 else newline + 1
            continue
        if source.startswith("/*", index):
            depth = 1
            index += 2
            while index < length and depth:
                if source.startswith("/*", index):
                    depth += 1
                    index += 2
                elif source.startswith("*/", index):
                    depth -= 1
                    index += 2
                else:
                    index += 1
            if depth:
                fail("unterminated nested Rust block comment in protocol source")
            continue
        raw = re.match(r"(?:b)?r(#+)?\"", source[index:])
        if raw:
            hashes = raw.group(1) or ""
            end = source.find('"' + hashes, index + raw.end())
            if end < 0:
                fail("unterminated Rust raw string in protocol source")
            index = end + 1 + len(hashes)
            continue
        if source[index] in ('"', "'"):
            quote = source[index]
            if quote == "'" and index + 2 < length and (source[index + 1].isalpha() or source[index + 1] == "_") and source[index + 2] != "'":
                index += 1
                continue
            index += 1
            while index < length:
                if source[index] == "\\":
                    index += 2
                elif source[index] == quote:
                    index += 1
                    break
                else:
                    index += 1
            continue
        if source[index].isalpha() or source[index] == "_":
            end = index + 1
            while end < length and (source[end].isalnum() or source[end] == "_"):
                end += 1
            output.append(source[index:end])
            index = end
            continue
        index += 1
    return output


def run_auxiliary_futex(args: argparse.Namespace, contract: Mapping[str, str], output: Path, work: Path) -> dict[str, object]:
    size = int(contract["futex_stream_bytes"])
    fold = contract["futex_fold"]
    payload = work / "futex.payload"
    declared_seed = int(contract["payload_seed"]) ^ 0xF07E
    payload_sha, values, effective_seed = generate_auxiliary_payload(
        payload, size, declared_seed
    )
    if effective_seed != (declared_seed ^ size) & MASK64:
        fail("auxiliary futex SplitMix64 seed derivation disagrees")
    require_payload_oracle(payload, payload_sha, values, size)
    freeze_payload(args, payload, payload_sha)
    region = work / "futex.region"
    region_bytes = int(contract["region_bytes"])
    chunk = int(contract["chunk_bytes"])
    capacity = int(contract["capacity"])
    timeout_ms = int(contract["peer_timeout_ms"])
    with region.open("xb") as stream:
        stream.truncate(region_bytes)
    actual_trace = output / "auxiliary.futex.actual.trace"
    cpus = tuple(int(value) for value in contract["cpus"].split(","))
    environment = {"POLYASM_EPIPE_EXACT_MODE": "futex-supervisor", "POLYASM_EPIPE_RUNNER": str(args.runner), "POLYASM_EPIPE_INPUT": str(payload), "POLYASM_EPIPE_PRODUCER_CPUS": str(cpus[0]), "POLYASM_EPIPE_CONSUMER_CPUS": str(cpus[-1]), "POLYASM_EPIPE_GUEST_MODULE": str(args.polyasm_module), "POLYASM_EPIPE_REGION": str(region), "POLYASM_EPIPE_CAPABILITY": contract["capability"], "POLYASM_EPIPE_REGION_BYTES": str(region_bytes), "POLYASM_EPIPE_CHUNK_BYTES": str(chunk), "POLYASM_EPIPE_RING_CAPACITY": str(capacity), "POLYASM_EPIPE_POOL_MIN_CHUNKS": str(capacity), "POLYASM_EPIPE_TIMEOUT_MS": str(timeout_ms), "POLYASM_EPIPE_EXPECTED_BYTES": str(size), "POLYASM_EPIPE_EXPECTED_FOLD_VALUE": str(values[fold]), "POLYASM_EPIPE_FOLD": fold}
    actual_argv = (str(args.strace), "-f", "-qq", "-e", "trace=futex,futex_waitv", "-o", str(actual_trace), str(args.adapter))
    actual_env = child_environment(environment)
    actual_preexec = affinity(())
    trial = DynstatTrial(args, "auxiliary-futex-actual")
    actual_process = subprocess.Popen(actual_argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=actual_env, preexec_fn=actual_preexec)
    deadline = time.monotonic() + args.arm_timeout
    try:
        actual_stdout, actual_stderr = actual_process.communicate(timeout=bounded_timeout(args, max(0.001, deadline - time.monotonic())))
    except BaseException:
        terminate(actual_process)
        trial.stop()
        raise
    measured = trial.stop()
    actual = Completed(actual_argv, actual_process.returncode, -actual_process.returncode if actual_process.returncode < 0 else 0, measured.elapsed_ns, actual_stdout, actual_stderr, start_ns=measured.start_ns, stop_ns=measured.stop_ns)
    require_process_groups_gone([actual_process], args.kill_grace)
    require_success([actual], "auxiliary futex actual")
    observed = terminals(actual.stdout + "\n" + actual.stderr)
    validate_terminal_set(
        observed,
        "guest",
        size,
        fold,
        values[fold],
        chunk * capacity,
        module_digest(args.polyasm_module.read_bytes()),
    )
    validate_region_header(
        region,
        output / "auxiliary.futex.actual.header.bin",
        observed,
        size,
        fold,
        values[fold],
        region_bytes,
        chunk,
        capacity,
        capacity,
        "guest",
    )
    actual_counts = futex_counts(actual_trace)
    if actual_counts != (0, 0, 0):
        fail(f"actual ePipe transport used futexes: {actual_counts}")
    positive_trace = output / "auxiliary.futex.positive.trace"
    positive = run([str(args.strace), "-f", "-qq", "-e", "trace=futex,futex_waitv", "-o", str(positive_trace), str(args.adapter)], 10, (), env={"POLYASM_EPIPE_EXACT_MODE": "futex-control"})
    require_success([positive], "auxiliary futex positive control")
    positive_counts = futex_counts(positive_trace)
    if positive_counts[0] <= 0 or positive_counts[1] <= 0 or positive_counts[2] <= 0 or "POLYASM_EPIPE_FUTEX_CONTROL v=1 wait_required=true terminal=success" not in positive.stdout:
        fail(f"contended futex positive control was not observed: {positive_counts}\n{positive.stdout}\n{positive.stderr}")
    region.unlink()
    require_payload_oracle(payload, payload_sha, values, size)
    source_audit = protocol_source_audit(args.repo)
    args.protocol_frozen = {str(row["path"]): str(row["sha256"]) for row in source_audit["rows"]}
    write_csv(output / "auxiliary.futex-source-audit.csv", tuple(source_audit["rows"][0]), source_audit["rows"])
    rows = [
        {"case": "actual_guest_and_producer", "run_tag": observed[0].run_tag, "input_sha256": payload_sha, "observed_bytes": size, "expected_fold_value": values[fold], "terminal_records": 2, "start_ns": measured.start_ns, "stop_ns": measured.stop_ns, "elapsed_ns": measured.elapsed_ns, "futex_wait_calls": actual_counts[0], "successful_futex_wait_calls": actual_counts[1], "futex_wake_calls": actual_counts[2], "rc": 0, "result": "pass", "trace": str(actual_trace)},
        {"case": "contended_lock_positive_control", "run_tag": "na", "input_sha256": "na", "observed_bytes": "na", "expected_fold_value": "na", "terminal_records": "na", "start_ns": "na", "stop_ns": "na", "elapsed_ns": "na", "futex_wait_calls": positive_counts[0], "successful_futex_wait_calls": positive_counts[1], "futex_wake_calls": positive_counts[2], "rc": 0, "result": "pass", "trace": str(positive_trace)},
    ]
    write_csv(output / "auxiliary.futex.csv", tuple(rows[0]), rows)
    return {"actual_waits": 0, "positive_waits": positive_counts[0], "source_lock_identifiers": source_audit["epipe_lock_identifiers"], "source_atomic_identifiers": source_audit["epipe_atomic_identifiers"], "source_files": len(source_audit["rows"]), "source_sha256": args.protocol_frozen, "input_stable": 1, "descendants_cleaned": 1, "status": "pass"}


def validate_size_envelope(contract: Mapping[str, str], summaries: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    lower_size = int(contract["size_crossover_lower_bytes"])
    upper_size = int(contract["size_crossover_upper_bytes"])
    alpha = float(contract["size_crossover_max_holm_p"])
    rows = []
    for fold in FOLDS:
        for control in contract["size_controls"].split(","):
            selected = {(int(row["stream_bytes"]), row["control"]): row for row in summaries if row["fold"] == fold and row["control"] == control}
            left = selected.get((lower_size, control))
            right = selected.get((upper_size, control))
            passed = left is not None and right is not None and float(left["pointwise_95_upper"]) < 1.0 and float(left["holm_p"]) < alpha and float(right["pointwise_95_lower"]) > 1.0 and float(right["holm_p"]) < alpha
            result = {"fold": fold, "control": control, "lower_stream_bytes": lower_size, "lower_pointwise_95_upper": "nan" if left is None else left["pointwise_95_upper"], "lower_holm_p": "nan" if left is None else left["holm_p"], "upper_stream_bytes": upper_size, "upper_pointwise_95_lower": "nan" if right is None else right["pointwise_95_lower"], "upper_holm_p": "nan" if right is None else right["holm_p"], "strict_holm_alpha": alpha, "result": "pass" if passed else "fail"}
            rows.append(result)
            if not passed:
                fail(f"protected-contract size crossover envelope failed: {result}")
    return rows


def validate_size_host_convergence(contract: Mapping[str, str], summaries: Sequence[Mapping[str, object]], trials: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    streams = [int(value) for value in contract["size_streams"].split(",")]
    lower_stream, upper_stream = streams[0], int(contract["size_max_stream_bytes"])
    span = upper_stream - lower_stream
    max_log = float(contract["size_max_host_abs_log_ratio"])
    max_slope = float(contract["size_max_guest_host_slope_ns_per_byte"])
    results = []
    for fold in FOLDS:
        points = {int(row["stream_bytes"]): row for row in summaries if row["sweep"] == "size" and row["fold"] == fold and row["control"] == "host"}
        overhead: dict[int, list[float]] = {stream: [] for stream in streams}
        for stream in streams:
            for block in range(1, int(contract["size_blocks"]) + 1):
                selected = [row for row in trials if row["sweep"] == "size" and int(row["stream_bytes"]) == stream and row["fold"] == fold and row["session"] == block and row["warmup"] == 0]
                guest = {int(row["outer_trial"]): int(row["elapsed_ns"]) for row in selected if row["arm"] == "guest"}
                host = {int(row["outer_trial"]): int(row["elapsed_ns"]) for row in selected if row["arm"] == "host"}
                if len(guest) != 5 or len(host) != 5 or guest.keys() != host.keys():
                    fail(f"size host overhead input cardinality differs: fold={fold} stream={stream} block={block}")
                overhead[stream].append(statistics.median(guest[key] - host[key] for key in guest))
        lower = points.get(lower_stream)
        upper = points.get(upper_stream)
        lower_delta = statistics.median(overhead[lower_stream])
        upper_delta = statistics.median(overhead[upper_stream])
        slope = abs(upper_delta - lower_delta) / span
        passed = len(points) == len(streams) and lower is not None and upper is not None and abs(math.log(float(lower["geometric_mean_ratio"]))) <= max_log and abs(math.log(float(upper["geometric_mean_ratio"]))) <= max_log and float(upper["pointwise_95_lower"]) <= 1.0 <= float(upper["pointwise_95_upper"]) and slope <= max_slope and sum(map(len, overhead.values())) == 60
        record = {"fold": fold, "expected_points": len(streams), "observed_points": len(points), "minimum_stream_bytes": lower_stream, "minimum_abs_log_ratio": "nan" if lower is None else abs(math.log(float(lower["geometric_mean_ratio"]))), "maximum_stream_bytes": upper_stream, "maximum_abs_log_ratio": "nan" if upper is None else abs(math.log(float(upper["geometric_mean_ratio"]))), "maximum_ci_contains_one": int(upper is not None and float(upper["pointwise_95_lower"]) <= 1.0 <= float(upper["pointwise_95_upper"])), "overhead_expected_blocks": 60, "overhead_observed_blocks": sum(map(len, overhead.values())), "minimum_median_guest_host_delta_ns": lower_delta, "maximum_median_guest_host_delta_ns": upper_delta, "absolute_endpoint_slope_ns_per_byte": slope, "max_allowed_slope_ns_per_byte": max_slope, "result": "pass" if passed else "fail"}
        results.append(record)
        if not passed:
            fail(f"protected-contract size host convergence failed: {record}")
    return results


def validate_geometry_envelope(contract: Mapping[str, str], summaries: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    direction = int(contract["geometry_direction_scope_chunk_bytes"])
    result = []
    for chunk in (int(value) for value in contract["geometry_chunks"].split(",")):
        for capacity in (int(value) for value in contract["geometry_capacities"].split(",")):
            label = f"chunk-{chunk}-capacity-{capacity}"
            cell = [row for row in summaries if row["label"] == label]
            if len(cell) != 8:
                fail(f"geometry cell {label} summary rows {len(cell)} != 8")
            for row in cell:
                if row["control"] not in ("pipe", "tcp"):
                    continue
                ratio = float(row["geometric_mean_ratio"])
                passed = chunk > direction or ratio > 1.0
                record = {"label": label, "chunk_bytes": chunk, "capacity": capacity, "fold": row["fold"], "control": row["control"], "geometric_mean_ratio": ratio, "direction_gated": int(chunk <= direction), "result": "pass" if passed else "fail"}
                result.append(record)
                if not passed:
                    fail(f"protected-contract geometry direction envelope failed: {record}")
    return result


def run_auxiliary_sweeps(args: argparse.Namespace, contract: Mapping[str, str], output: Path, work: Path) -> dict[str, object]:
    base_cpus = tuple(int(value) for value in contract["cpus"].split(","))
    cpus = PlacementCpus(base_cpus, (base_cpus[0],), (base_cpus[-1],))
    logs = output / "auxiliary.sweep.logs"
    logs.mkdir()
    cells = []
    index = 0
    for size in (int(value) for value in contract["size_streams"].split(",")):
        index += 1
        cells.append(("size", f"stream-{size}", size, int(contract["chunk_bytes"]), int(contract["capacity"]), int(contract["size_blocks"]), int(contract["sweep_seed"]) + index))
    for chunk in (int(value) for value in contract["geometry_chunks"].split(",")):
        for capacity in (int(value) for value in contract["geometry_capacities"].split(",")):
            index += 1
            cells.append(("geometry", f"chunk-{chunk}-capacity-{capacity}", int(contract["geometry_stream_bytes"]), chunk, capacity, int(contract["geometry_blocks"]), int(contract["sweep_seed"]) + index))
    if len(cells) != 14:
        fail(f"auxiliary sweep cells {len(cells)} != 14")
    all_rows: list[dict[str, object]] = []
    all_summary: list[dict[str, object]] = []
    size_rows = geometry_rows = 0
    fair_envelope = int(contract["geometry_fair_envelope_bytes"])
    for kind, label, size, chunk, capacity, blocks, seed in cells:
        declared = chunk * capacity
        if declared > fair_envelope:
            fail(f"declared sweep cell exceeds immutable fair envelope: {label} {declared}>{fair_envelope}")
        payload = work / f"{kind}-{label}.payload"
        input_seed = int(contract["payload_seed"]) ^ seed
        payload_sha, folds, effective_seed = generate_auxiliary_payload(
            payload, size, input_seed
        )
        if effective_seed != (input_seed ^ size) & MASK64:
            fail("auxiliary sweep SplitMix64 seed derivation disagrees")
        require_payload_oracle(payload, payload_sha, folds, size)
        freeze_payload(args, payload, payload_sha)
        deadline_label = f"{kind}:{label}"
        with sweep_cell_deadline(
            args,
            deadline_label,
            int(contract["campaign_timeout_seconds"]),
        ):
            rows, summaries = run_scheduled_cell(args, f"{kind}-{label}", "auxiliary", seed, input_seed, cpus, payload, payload_sha, folds, stream_bytes=size, region_bytes=int(contract["region_bytes"]), chunk=chunk, capacity=capacity, capability=int(contract["capability"]), timeout_ms=int(contract["peer_timeout_ms"]), blocks=blocks, repetitions=int(contract["primary_rotations"]), warmups=int(contract["primary_warmups"]), logs=logs, require_assigned_significance=False)
        for row in rows:
            row["sweep"] = kind
            row["label"] = label
            row["stream_bytes"] = size
            row["region_bytes"] = int(contract["region_bytes"])
            row["chunk_bytes"] = chunk
            row["capacity"] = capacity
        for row in summaries:
            row["sweep"] = kind
            row["label"] = label
            row["stream_bytes"] = size
            row["region_bytes"] = int(contract["region_bytes"])
            row["chunk_bytes"] = chunk
            row["capacity"] = capacity
        all_rows.extend(rows)
        all_summary.extend(summaries)
        if kind == "size":
            size_rows += len(rows)
        else:
            geometry_rows += len(rows)
    if size_rows != 3600 or geometry_rows != 1080 or len(all_rows) != 4680:
        fail(f"auxiliary sweep cardinality differs: size={size_rows} geometry={geometry_rows} total={len(all_rows)}")
    write_csv(output / "auxiliary.sweeps.csv", tuple(all_rows[0]), all_rows)
    write_csv(output / "auxiliary.sweeps.summary.csv", tuple(all_summary[0]), all_summary)
    crossover = validate_size_envelope(contract, all_summary)
    host_convergence = validate_size_host_convergence(contract, all_summary, all_rows)
    geometry = validate_geometry_envelope(contract, all_summary)
    write_csv(output / "auxiliary.size-envelope.csv", tuple(crossover[0]), crossover)
    write_csv(output / "auxiliary.size-host-convergence.csv", tuple(host_convergence[0]), host_convergence)
    write_csv(output / "auxiliary.geometry-envelope.csv", tuple(geometry[0]), geometry)
    deadline_rows = [
        {
            "cell": evidence.label,
            "timeout_seconds": int(evidence.timeout_seconds),
            "elapsed_ns": evidence.elapsed_ns,
            "status": evidence.status,
        }
        for evidence in args.cell_deadline_evidence
    ]
    expected_deadlines = {
        f"size:stream-{size}"
        for size in (int(value) for value in contract["size_streams"].split(","))
    } | {
        f"geometry:chunk-{chunk}-capacity-{capacity}"
        for chunk in (int(value) for value in contract["geometry_chunks"].split(","))
        for capacity in (int(value) for value in contract["geometry_capacities"].split(","))
    }
    if (
        len(deadline_rows) != 14
        or {row["cell"] for row in deadline_rows} != expected_deadlines
        or any(
            row["timeout_seconds"] != int(contract["campaign_timeout_seconds"])
            or not 0 < row["elapsed_ns"] <= row["timeout_seconds"] * 1_000_000_000
            or row["status"] != "pass"
            for row in deadline_rows
        )
    ):
        fail(f"auxiliary per-cell deadline evidence differs: {deadline_rows!r}")
    write_csv(
        output / "auxiliary.sweep-deadlines.csv",
        tuple(deadline_rows[0]),
        deadline_rows,
    )
    return {
        "size_raw_rows": size_rows,
        "geometry_raw_rows": geometry_rows,
        "size_envelope_rows": len(crossover),
        "size_host_convergence_rows": len(host_convergence),
        "geometry_envelope_rows": len(geometry),
        "cell_deadline_rows": len(deadline_rows),
        "cell_timeout_seconds": int(contract["campaign_timeout_seconds"]),
        "cell_deadlines": "pass",
        "status": "pass",
    }


def validate_protected_sources(repo: Path) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    primary_path = regular_file(repo / PRIMARY_CONTRACT)
    auxiliary_path = regular_file(repo / AUXILIARY_CONTRACT)
    primary_source_path = regular_file(repo / PRIMARY_SOURCE)
    capability_source_path = regular_file(repo / CAPABILITY_SOURCE)
    auxiliary_source_path = regular_file(repo / AUXILIARY_SOURCE)
    primary = parse_contract(primary_path)
    auxiliary = parse_contract(auxiliary_path)
    require_contract(primary, PRIMARY_EXPECTED, "primary")
    require_contract(auxiliary, AUXILIARY_EXPECTED, "auxiliary")
    primary_source = primary_source_path.read_text(encoding="utf-8")
    capability_source = capability_source_path.read_text(encoding="utf-8")
    auxiliary_source = auxiliary_source_path.read_text(encoding="utf-8")
    primary_fragments = [
        "const ARMS: [Arm; 5]", "[Arm::Guest, Arm::Host, Arm::Window, Arm::Pipe, Arm::Tcp]",
        "const FOLDS: [Fold; 2] = [Fold::Fnv, Fold::Crc32c]", "rng.shuffle(&mut rotations[config.warmups..])",
        "scheduled_arm(row, position)", "guest / control_value", "confirmatory_cell_pass",
        "row.lower > 1.0", "row.holm_p < 0.05",
    ]
    capability_fragments = [
        '"unknown_capability"', '"extent_exceeded"', '"raw_filesrc_denied"', '"unknown_element"',
        '"malformed_command"', '"reference_syntax"', '"zero_size"', '"relative_offset_overflow"',
        '"wait_budget_exceeded"', '"command_byte_budget"', '"parsed_node_budget"',
        '"queue_entry_budget"', 'name: "truncated_backing"', "ordinary_failure && terminal_pass",
    ]
    auxiliary_fragments = [
        "blocks * folds.len() * streams.len()", "config.payload_seed ^ index as u64",
        "config.size_streams", "config.geometry_chunks", "config.geometry_capacities",
        "expected_nested_schedule", "trials.len() != expected.len() * PROFILE_ARMS.len()",
        "actual_counts.waits == 0", "positive_counts.waits > 0", "positive_counts.successful_waits > 0",
        "lower_ci_below", "upper_ci_above", "cell_rows == 8", "value > 1.0",
    ]
    for label, source, fragments in (("primary", primary_source, primary_fragments), ("capability", capability_source, capability_fragments), ("auxiliary", auxiliary_source, auxiliary_fragments)):
        absent = [fragment for fragment in fragments if fragment not in source]
        if absent:
            fail(f"{label} protected driver semantic surface drift: absent={absent}")
    paths = [primary_path, auxiliary_path, primary_source_path, capability_source_path, auxiliary_source_path]
    observed = freeze(paths)
    expected_hashes = {str(repo / relative): digest for relative, digest in PROTECTED_SHA256.items()}
    if observed != expected_hashes:
        fail(f"protected functional-contract byte identity drift: observed={observed} expected={expected_hashes}")
    return primary, auxiliary, observed


def parse_arguments(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Replay protected ePipe semantics and measure the fresh current environment")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--polyasm-module", type=Path, required=True)
    parser.add_argument("--foldpipe", type=Path, required=True)
    parser.add_argument("--foldwindow", type=Path, required=True)
    parser.add_argument("--strace", type=Path, required=True)
    parser.add_argument("--systemd-run", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    values = parser.parse_args(argv)
    values.repo = values.repo.resolve(strict=True)
    for field in ("runner", "adapter", "polyasm_module", "foldpipe", "foldwindow", "strace", "systemd_run"):
        value = regular_file(Path(getattr(values, field)), executable=field != "polyasm_module")
        setattr(values, field, value)
    for field in ("work_dir", "output", "report"):
        value = Path(getattr(values, field)).absolute().resolve(strict=False)
        setattr(values, field, value)
    destinations = (values.work_dir, values.output, values.report)
    if any(
        paths_overlap(left, right)
        for index, left in enumerate(destinations)
        for right in destinations[index + 1 :]
    ) or values.report.is_dir():
        fail(
            "--work-dir, --output, and --report must be distinct, "
            "non-overlapping canonical paths"
        )
    if any(paths_overlap(path, values.repo) for path in destinations):
        fail("work/output/report paths must not overlap the protected repository")
    if values.work_dir.exists() or values.output.exists() or values.report.exists():
        fail("work/output/report paths must not exist before the exact campaign")
    return values


def evidence_manifest(output: Path) -> tuple[Path, str, int]:
    manifest = output / "evidence.sha256.csv"
    paths = sorted(path for path in output.rglob("*") if path.is_file() and not path.is_symlink() and path != manifest)
    rows = [{"path": str(path.relative_to(output)), "bytes": path.stat().st_size, "sha256": sha256_file(path)} for path in paths]
    write_csv(manifest, ("path", "bytes", "sha256"), rows)
    return manifest, sha256_file(manifest), len(rows)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = parse_arguments(sys.argv[1:] if argv is None else argv)
        args.invocation_argv = tuple(sys.argv if argv is None else argv)
        primary_contract, auxiliary_contract, protected = validate_protected_sources(args.repo)
        source_closure = functional_source_closure(args.repo)
        configure_supervision(primary_contract)
        enable_child_subreaper()
        protected_tool_identity = {}
        for label, path, key in (("strace", args.strace, "strace_tool_sha256"), ("systemd-run", args.systemd_run, "systemd_run_tool_sha256")):
            observed = sha256_file(path)
            expected = auxiliary_contract[key]
            protected_tool_identity[label] = {
                "expected_sha256": expected,
                "fresh_current_sha256": observed,
                "byte_identical": observed == expected,
            }
        if int(primary_contract["arm_timeout_ms"]) != int(auxiliary_contract["arm_timeout_seconds"]) * 1000:
            fail("primary/auxiliary arm timeout contracts disagree")
        args.arm_timeout = int(auxiliary_contract["arm_timeout_seconds"])
        args.cell_deadline_evidence = []
        args.kill_grace = int(primary_contract["kill_grace_ms"]) / 1000.0
        args.readiness_timeout = int(auxiliary_contract["readiness_timeout_ms"]) / 1000.0
        args.profile_cleanup_timeout = int(auxiliary_contract["profile_cgroup_cleanup_timeout_ms"]) / 1000.0
        args.profile_sample_interval = int(auxiliary_contract["profile_memory_sample_interval_ms"]) / 1000.0
        args.payload_frozen = {}
        fresh_start = fresh_environment_provenance(args)
        artifacts = freeze([args.runner, args.adapter, args.polyasm_module, args.foldpipe, args.foldwindow, args.strace, args.systemd_run, regular_file(args.systemd_run.parent / "systemctl", executable=True)])
        args.work_dir.mkdir(mode=0o700)
        args.output.mkdir(mode=0o700)
        report: dict[str, object] = {
            "schema": "polyasm-epipe-functional-replay-fresh-performance-v1",
            "functional_replay": {"authority": "protected source/config semantic contract", "historical_binary_executed": False, "historical_performance_identity_claimed": False, "scope": "full schedules, payloads, producer/provider/guest, terminals, and cardinalities"},
            "fresh_current_performance": {"authority": "linked dynstat TrialTimer", "historical_environment_identity_claimed": False, "boundary": primary_contract["timing_boundary"]},
            "historical_performance": {"status": "blocked", "reason": "protected cargo/rustc, systemd manager, kernel, and hardware environment are not reproducible from source/config or client bytes; historical comparison is forbidden"},
            "process_supervision": {"child_subreaper": 1, "direct_child_pdeathsig": "SIGKILL", "identity": "pid-plus-proc-start-ticks", "escaped_descendants_detected": 0, "adopted_descendant_residue": 0},
            "protected_client_tool_identity": protected_tool_identity,
            "scope": "functional semantic replay plus fresh-current measurements; no shortening surface",
            "timing": {"authority": "dynstat", "clock": "CLOCK_MONOTONIC_RAW", "boundary": primary_contract["timing_boundary"], "arm_timeout_ms": primary_contract["arm_timeout_ms"], "peer_timeout_ms": primary_contract["peer_timeout_ms"], "sweep_cell_timeout_seconds": auxiliary_contract["campaign_timeout_seconds"], "sweep_cell_timeout_scope": "each-size-or-geometry-primary-cell", "readiness_timeout_ms": auxiliary_contract["readiness_timeout_ms"], "kill_grace_ms": primary_contract["kill_grace_ms"], "poll_ms": primary_contract["poll_ms"]},
            "lane_qualification": run_lane_qualification(args, args.output),
            "primary": run_primary(args, primary_contract, args.output, args.work_dir),
            "capability": run_capability(args, args.output, args.work_dir),
        }
        report["auxiliary_profile"] = run_auxiliary_profile(args, auxiliary_contract, args.output, args.work_dir)
        report["auxiliary_futex"] = run_auxiliary_futex(args, auxiliary_contract, args.output, args.work_dir)
        report["auxiliary_sweeps"] = run_auxiliary_sweeps(args, auxiliary_contract, args.output, args.work_dir)
        final_adopted = cleanup_adopted_descendants(args.kill_grace)
        if final_adopted or ADOPTED_DESCENDANT_IDENTITIES:
            fail(
                "exact campaign retained escaped/adopted descendant evidence: "
                f"final={sorted(final_adopted)!r} "
                f"observed={sorted(ADOPTED_DESCENDANT_IDENTITIES)!r}"
            )
        fresh_end = fresh_environment_provenance(args)
        if fresh_end != fresh_start:
            fail(f"fresh-current environment changed during campaign: start={fresh_start!r} end={fresh_end!r}")
        check_frozen(protected)
        check_frozen(source_closure)
        check_frozen(artifacts)
        check_frozen(args.protocol_frozen)
        check_frozen(args.payload_frozen)
        manifest, manifest_hash, artifact_count = evidence_manifest(args.output)
        report.update({"protected_sha256": protected, "functional_source_closure_sha256": source_closure, "functional_source_closure_start": source_closure, "functional_source_closure_end": source_closure, "fresh_environment_start": fresh_start, "fresh_environment_end": fresh_end, "execution_artifact_sha256": artifacts, "execution_artifact_start": artifacts, "execution_artifact_end": artifacts, "payload_artifact_sha256": args.payload_frozen, "payload_artifact_start": args.payload_frozen, "payload_artifact_end": args.payload_frozen, "evidence_manifest": str(manifest), "evidence_manifest_sha256": manifest_hash, "evidence_artifact_count": artifact_count, "status": "pass"})
        with args.report.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(report, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        return 0
    except (CampaignError, OSError, ValueError, subprocess.SubprocessError) as error:
        if SUPERVISION_CONTRACT is not None:
            try:
                cleanup_adopted_descendants(supervision_grace())
            except (CampaignError, OSError) as cleanup_error:
                error = CampaignError(f"{error}; descendant cleanup: {cleanup_error}")
        print(f"epipe_exact_campaign: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
