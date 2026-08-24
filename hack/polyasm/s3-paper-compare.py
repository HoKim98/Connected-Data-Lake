#!/usr/bin/env python3
"""Fail-closed comparison for paired immutable S3 paper campaigns."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess


SIZES = (4096, 16384, 65536, 262144, 1048576, 4194304, 16777216)
CELLS = {
    f"{store}-{operation}-d60-c20-s{size}.json"
    for store in ("cdl", "minio")
    for operation in ("get", "put")
    for size in SIZES
}
CDL_CELLS = {cell for cell in CELLS if cell.startswith("cdl-")}
WARP_VERSION = "1.3.0 - 5e1fbce"
WARP_SHA256 = "1d00a5180e9f95463805b23a1e04daef15761b2906cf6f5ac4260413e32a96a3"


def unique_object(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError(f"duplicate JSON key: {key}")
        output[key] = value
    return output


def strict_json(payload: bytes):
    return json.loads(
        payload.decode("utf-8", errors="strict"),
        object_pairs_hook=unique_object,
        parse_constant=lambda value: (_ for _ in ()).throw(
            ValueError(f"non-finite JSON value: {value}")
        ),
    )


def plain_file(path: Path) -> os.stat_result:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError(f"not a single-link regular file: {path}")
    return metadata


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_warp(path: Path) -> None:
    plain_file(path)
    version = subprocess.run(
        [str(path), "--version"], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
    ).stdout.decode("utf-8", errors="strict").strip()
    if sha256(path) != WARP_SHA256 or version != f"warp version {WARP_VERSION}":
        raise ValueError("Warp comparison tool differs from the pinned paper binary")


def plain_directory(path: Path) -> Path:
    lexical = Path(os.path.abspath(path))
    resolved = path.resolve(strict=True)
    metadata = path.lstat()
    if lexical != resolved or not stat.S_ISDIR(metadata.st_mode):
        raise ValueError(f"not a canonical plain directory: {path}")
    return resolved


@contextmanager
def staged_output_directory(output: Path):
    """Publish a complete comparison with one same-parent atomic rename."""
    if output.name in ("", ".", ".."):
        raise ValueError("comparison output has no plain basename")
    parent = plain_directory(output.parent)
    final = parent / output.name
    if Path(os.path.abspath(output)) != final:
        raise ValueError("comparison output is not a canonical child path")
    pending = final.with_name(final.name + ".pending")
    for path in (final, pending):
        if path.exists() or path.is_symlink():
            raise ValueError(f"comparison output path already exists: {path}")
    pending.mkdir(mode=0o700)
    try:
        yield pending
        pending.rename(final)
    except BaseException:
        if pending.exists() or pending.is_symlink():
            shutil.rmtree(pending)
        raise


def within(root: Path, relative: str) -> Path:
    if not relative or relative.startswith("/") or "\\" in relative:
        raise ValueError("noncanonical relative evidence path")
    parts = Path(relative).parts
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("escaping relative evidence path")
    candidate = root.joinpath(*parts)
    if candidate.resolve(strict=True) != candidate.absolute():
        raise ValueError(f"evidence path crosses a symlink: {candidate}")
    plain_file(candidate)
    return candidate


def parse_manifest(path: Path) -> dict[str, str]:
    plain_file(path)
    output = {}
    for line in path.read_text(encoding="utf-8", errors="strict").splitlines():
        if line.count("=") != 1:
            raise ValueError(f"noncanonical campaign manifest row: {line!r}")
        key, value = line.split("=", 1)
        if not re.fullmatch(r"[a-z][a-z0-9_]*", key) or not value or key in output:
            raise ValueError(f"invalid campaign manifest row: {line!r}")
        output[key] = value
    return output


def parse_evidence(path: Path) -> dict[str, int | str]:
    values = parse_manifest(path)
    output: dict[str, int | str] = {}
    for key, value in values.items():
        if key == "engine":
            output[key] = value
        elif re.fullmatch(r"0|[1-9][0-9]*", value):
            output[key] = int(value)
        else:
            raise ValueError(f"noncanonical backend-evidence value: {key}={value}")
    return output


def parse_map(payload: str) -> dict[tuple[int, str], tuple[str, str]]:
    output = {}
    for line in payload.splitlines():
        fields = line.split("\t")
        if len(fields) != 4 or not re.fullmatch(r"0|[1-9][0-9]?", fields[0]):
            raise ValueError(f"noncanonical raw/result map row: {line!r}")
        epoch = int(fields[0])
        cell = fields[1]
        if epoch >= 100 or cell not in CELLS:
            raise ValueError(f"unknown raw/result map key: {(epoch, cell)!r}")
        key = (epoch, cell)
        if key in output:
            raise ValueError(f"duplicate raw/result map key: {key!r}")
        output[key] = (fields[2], fields[3])
    expected = {(epoch, cell) for epoch in range(100) for cell in CELLS}
    if set(output) != expected:
        raise ValueError("raw/result map is not exactly 100 x 28 cells")
    return output


def parse_cpu_pool(value: str) -> set[int]:
    if not value or value.strip() != value:
        raise ValueError("noncanonical empty CPU pool")
    cpus = set()
    for member in value.split(","):
        if re.fullmatch(r"0|[1-9][0-9]*", member) is None:
            raise ValueError("noncanonical CPU pool member")
        cpu = int(member)
        if cpu in cpus:
            raise ValueError("duplicate CPU pool member")
        cpus.add(cpu)
    if value != ",".join(str(cpu) for cpu in sorted(cpus)):
        raise ValueError("CPU pool members are not in canonical order")
    return cpus


def parse_cpu_map(payload: str) -> tuple[set[int], set[int]]:
    rows = payload.splitlines()
    if len(rows) != 56:
        raise ValueError("paired CPU map does not contain 56 workers")
    pools = []
    for worker, row in enumerate(rows):
        fields = row.split("\t")
        if len(fields) != 2 or fields[0] != str(worker):
            raise ValueError("paired CPU worker identity is noncanonical")
        pools.append(parse_cpu_pool(fields[1]))
    wasmtime, polyasm = pools[0], pools[28]
    if (
        not wasmtime
        or not polyasm
        or wasmtime & polyasm
        or any(pool != wasmtime for pool in pools[:28])
        or any(pool != polyasm for pool in pools[28:])
    ):
        raise ValueError("paired CPU map does not contain two disjoint engine pools")
    return wasmtime, polyasm


def recursive_values(value, key: str):
    if isinstance(value, dict):
        for name, member in value.items():
            if name == key:
                yield member
            yield from recursive_values(member, key)
    elif isinstance(value, list):
        for member in value:
            yield from recursive_values(member, key)


def median_bps(value) -> int:
    candidates = {
        member
        for member in recursive_values(value, "median_bps")
        if isinstance(member, int) and not isinstance(member, bool) and member > 0
    }
    if len(candidates) != 1:
        raise ValueError(f"result has no unique positive median_bps: {candidates!r}")
    return candidates.pop()


def timestamp(value) -> Fraction:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        scale = 1_000_000_000 if value < 10**12 else 1_000_000 if value < 10**15 else 1
        return Fraction(value * scale)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timestamp lacks an offset")
        return Fraction(round(parsed.timestamp() * 1_000_000_000))
    raise ValueError("unsupported timestamp")


def measured_interval(value) -> tuple[Fraction, Fraction]:
    candidates = set()
    def visit(member):
        if isinstance(member, dict):
            if "start" in member and "end" in member:
                try:
                    start, end = timestamp(member["start"]), timestamp(member["end"])
                except (TypeError, ValueError, OverflowError):
                    pass
                else:
                    if end > start and end - start >= 59_000_000_000:
                        candidates.add((start, end))
            for child in member.values():
                visit(child)
        elif isinstance(member, list):
            for child in member:
                visit(child)
    visit(value)
    if not candidates:
        raise ValueError("result has no complete 60-second measurement interval")
    widest = max(end - start for start, end in candidates)
    widest_candidates = {item for item in candidates if item[1] - item[0] == widest}
    if len(widest_candidates) != 1:
        raise ValueError("result has ambiguous widest measurement intervals")
    return widest_candidates.pop()


def exact_median(values: list[int]) -> Fraction:
    if len(values) != 100 or any(value <= 0 for value in values):
        raise ValueError("cell does not contain 100 positive epoch measurements")
    ordered = sorted(values)
    return Fraction(ordered[49] + ordered[50], 2)


def load_campaign(root: Path, expected_engine: str):
    root = plain_directory(root)
    manifest = parse_manifest(root / "campaign-manifest.txt")
    required = {
        "engine": expected_engine,
        "paired": "true",
        "worker_offset": "28" if expected_engine == "polyasm" else "0",
        "cell_shards": "28",
        "global_workers": "56",
        "cpu_allocation": "paired-node0-smt-pools-v1",
        "engine_deadline_seconds": "7000",
        "wall_target_seconds": "7200",
        "timed_measurement_seconds": "168000",
        "warp_version": "1.3.0 - 5e1fbce",
        "runtime_container_authority": "rootful-podman-host-userns-v1",
        "runtime_capabilities": "CAP_BPF,CAP_NET_ADMIN",
        "runtime_no_new_privileges": "true",
        "runtime_bpf_probe": "prog-load-and-test-run-pass",
    }
    if any(manifest.get(key) != value for key, value in required.items()):
        raise ValueError(f"{expected_engine} campaign manifest differs: {manifest!r}")
    evidence = parse_evidence(root / "backend-evidence.txt")
    common_evidence = {
        "engine": expected_engine,
        "json_results": 2800,
        "cdl_logs": 1400,
        "minio_logs": 1400,
        "raw_archives": 2800,
        "raw_result_pairs": 2800,
        "verified_minio_cells_without_polyasm": 1400,
    }
    engine_evidence = (
        {
            "verified_cdl_cells": 1400,
            "verified_artifacts": 10,
            "verified_epochs": 100,
            "verified_epoch_artifact_pairs": 1000,
            "verified_work_id": 3036732459,
        }
        if expected_engine == "polyasm"
        else {
            "verified_cdl_cells": 0,
            "verified_artifacts": 0,
            "verified_epochs": 0,
            "verified_epoch_artifact_pairs": 0,
            "verified_work_id": 0,
        }
    )
    expected_evidence = common_evidence | engine_evidence
    if evidence != expected_evidence:
        raise ValueError(f"{expected_engine} backend evidence differs: {evidence!r}")
    mapping_path = root / "raw-result-map.tsv"
    plain_file(mapping_path)
    mapping = parse_map(mapping_path.read_text(encoding="utf-8", errors="strict"))
    rows = {}
    identities = {}
    for key, (result_name, raw_name) in mapping.items():
        result = within(root, result_name)
        raw = within(root, raw_name)
        if result.name != key[1]:
            raise ValueError(f"result basename differs from cell key: {result}")
        for path in (result, raw):
            metadata = path.stat()
            identity = (metadata.st_dev, metadata.st_ino)
            if identity in identities:
                raise ValueError(f"evidence inode reused: {identities[identity]} and {path}")
            identities[identity] = path
        value = strict_json(result.read_bytes())
        rows[key] = (result, raw, median_bps(value), measured_interval(value))
    return root, manifest, evidence, rows


def self_test() -> None:
    sample = {
        "throughput": {"median_bps": 42},
        "measure": {"start": "2026-08-21T00:00:00Z", "end": "2026-08-21T00:01:00Z"},
    }
    assert median_bps(sample) == 42
    assert measured_interval(sample)[1] - measured_interval(sample)[0] == 60_000_000_000
    assert exact_median(list(range(1, 101))) == Fraction(101, 2)
    try:
        strict_json(b'{"a":1,"a":2}')
    except ValueError:
        pass
    else:
        raise AssertionError("accepted duplicate JSON key")
    valid = "\n".join(
        f"{epoch}\t{cell}\tresults/{epoch}/{cell}\traw/{epoch}/{cell}.zst"
        for epoch in range(100)
        for cell in sorted(CELLS)
    ) + "\n"
    assert len(parse_map(valid)) == 2800
    valid_cpu_map = "".join(
        f"{worker}\t{('0,1' if worker < 28 else '2,3')}\n"
        for worker in range(56)
    )
    assert parse_cpu_map(valid_cpu_map) == ({0, 1}, {2, 3})
    for forged in (valid.rsplit("\n", 2)[0] + "\n", valid + valid.splitlines()[0] + "\n"):
        try:
            parse_map(forged)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted incomplete or duplicate raw/result map")
    try:
        parse_cpu_map(valid_cpu_map.replace("28\t2,3", "28\t0,1"))
    except ValueError:
        pass
    else:
        raise AssertionError("accepted overlapping paired CPU pools")
    from tempfile import TemporaryDirectory
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        complete = root / "complete"
        with staged_output_directory(complete) as pending:
            (pending / "receipt").write_text("complete\n", encoding="ascii")
            if complete.exists():
                raise AssertionError("published an incomplete S3 comparison")
        if (complete / "receipt").read_text(encoding="ascii") != "complete\n":
            raise AssertionError("did not atomically publish the S3 comparison")
        failed = root / "failed"
        try:
            with staged_output_directory(failed) as pending:
                (pending / "partial").write_text("partial\n", encoding="ascii")
                raise RuntimeError("injected comparison failure")
        except RuntimeError:
            pass
        else:
            raise AssertionError("comparison failure injection did not run")
        if failed.exists() or failed.with_name("failed.pending").exists():
            raise AssertionError("retained or promoted a partial S3 comparison")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--cpu-map", type=Path)
    parser.add_argument("--warp", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("wasmtime_root", type=Path, nargs="?")
    parser.add_argument("polyasm_root", type=Path, nargs="?")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if any(value is None for value in (
        args.cpu_map, args.warp, args.output, args.wasmtime_root, args.polyasm_root
    )):
        parser.error("paired comparison requires both roots, --cpu-map, --warp and --output")
    plain_file(args.cpu_map)
    parse_cpu_map(args.cpu_map.read_text(encoding="ascii", errors="strict"))
    verify_warp(args.warp)
    wasmtime_root, wasmtime_manifest, wasmtime_evidence, wasmtime = load_campaign(
        args.wasmtime_root, "wasmtime"
    )
    polyasm_root, polyasm_manifest, polyasm_evidence, polyasm = load_campaign(
        args.polyasm_root, "polyasm"
    )
    shared = (
        "protected_source_sha256", "runtime_image", "minio_image",
        "minio_version", "warp_version", "warp_sha256", "global_workers",
        "cpu_map_sha256", "cpu_allocation", "engine_deadline_seconds",
        "runtime_uid", "runtime_gid",
        "runtime_container_authority", "runtime_capabilities",
        "runtime_no_new_privileges", "runtime_seccomp_source_sha256",
        "runtime_seccomp_profile_sha256", "runtime_bpf_probe_sha256",
        "runtime_bpf_probe",
    )
    if any(wasmtime_manifest.get(key) != polyasm_manifest.get(key) for key in shared):
        raise SystemExit("paired campaign authorities differ")
    cpu_hash = subprocess.run(
        ["sha256sum", str(args.cpu_map)], check=True, capture_output=True, text=True
    ).stdout.split()[0]
    if wasmtime_manifest.get("cpu_map_sha256") != cpu_hash:
        raise SystemExit("paired campaign CPU-map identity differs")
    if wasmtime_evidence["raw_result_pairs"] != polyasm_evidence["raw_result_pairs"]:
        raise SystemExit("paired backend evidence inventories differ")
    if set(wasmtime) != set(polyasm):
        raise SystemExit("paired campaign cell keys differ")
    for key in wasmtime:
        left = wasmtime[key][3]
        right = polyasm[key][3]
        if max(left[0], right[0]) >= min(left[1], right[1]):
            raise SystemExit(f"paired measurement intervals do not overlap: {key!r}")
    for engine, rows in (("wasmtime", wasmtime), ("polyasm", polyasm)):
        by_cell = {cell: [] for cell in CELLS}
        intervals = {cell: [] for cell in CELLS}
        for (epoch, cell), (_, _, speed, interval) in rows.items():
            by_cell[cell].append(speed)
            intervals[cell].append((interval, epoch))
        for cell, values in by_cell.items():
            exact_median(values)
            ordered = sorted(intervals[cell])
            if any(left[0][1] > right[0][0] for left, right in zip(ordered, ordered[1:])):
                raise SystemExit(f"{engine} reused overlapping epochs for {cell}")

    report = []
    for cell in sorted(CDL_CELLS):
        wasmtime_median = exact_median([
            wasmtime[(epoch, cell)][2] for epoch in range(100)
        ])
        polyasm_median = exact_median([
            polyasm[(epoch, cell)][2] for epoch in range(100)
        ])
        if polyasm_median < wasmtime_median:
            raise SystemExit(
                f"PolyASM is slower in {cell}: {polyasm_median} < {wasmtime_median} B/s"
            )
        report.append(
            f"{cell}\t{wasmtime_median.numerator}/{wasmtime_median.denominator}\t"
            f"{polyasm_median.numerator}/{polyasm_median.denominator}"
        )
    comparisons = [
        (key, wasmtime[key], polyasm[key]) for key in sorted(wasmtime)
    ]
    with staged_output_directory(args.output) as pending:
        (pending / "cmp").mkdir()

        def compare_raw(item):
            key, (_, wasmtime_raw, _, _), (_, polyasm_raw, _, _) = item
            epoch, cell = key
            target = pending / "cmp" / (
                f"{epoch:03d}-{cell.removesuffix('.json')}.txt"
            )
            result = subprocess.run(
                [
                    str(args.warp), "cmp", "--no-color",
                    str(wasmtime_raw), str(polyasm_raw),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            if result.returncode != 0:
                raise ValueError(
                    f"pinned Warp comparison failed for {key!r}: "
                    + result.stderr.decode("utf-8", errors="strict")
                )
            target.write_bytes(result.stdout)
            return key

        with ThreadPoolExecutor(max_workers=16) as pool:
            completed = list(pool.map(compare_raw, comparisons))
        if len(completed) != 2800 or len(set(completed)) != 2800:
            raise SystemExit("paired Warp comparison inventory is incomplete")
        (pending / "median-throughput.tsv").write_text(
            "cell\twasmtime_median_bps\tpolyasm_median_bps\n"
            + "\n".join(report) + "\n",
            encoding="ascii",
        )
        (pending / "complete.txt").write_text(
            "paired_s3_cells=2800\ncdl_medians=14\npolyasm_not_slower=true\n",
            encoding="ascii",
        )


if __name__ == "__main__":
    main()
