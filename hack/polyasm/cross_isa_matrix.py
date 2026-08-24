#!/usr/bin/env python3
"""Run and verify the honest PolyASM cross-ISA execution matrix."""

from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import time
from typing import Any


SCHEMA = "polyasm-cross-isa-matrix-v2"
ORACLE = "Hello, PolyASM!\n"
SAMPLES_PER_ORDER = 5
ENGINES = (
    {
        "role": "high-performance",
        "selector": "ebpf",
        "identity": "polyasm-user-ebpf",
    },
    {
        "role": "portable-baseline",
        "selector": "interpreter",
        "identity": "polyasm-interpreter",
    },
)
ORDERS = (
    ("high-portable", ("high-performance", "portable-baseline")),
    ("portable-high", ("portable-baseline", "high-performance")),
)
ENVIRONMENTS = {
    "x86_64": ("native", "native-host-observation-only"),
    "aarch64": ("qemu-user", "emulated-comparative-only"),
    "riscv64": ("qemu-user", "emulated-comparative-only"),
}
IDENTITY_KEYS = {"device", "inode", "mtime_ns", "path", "size"}
ROW_KEYS = {
    "elapsed_ns",
    "end_ns",
    "engine_identity",
    "order",
    "order_index",
    "pair",
    "position",
    "role",
    "selector",
    "start_ns",
}
MEDIAN_KEYS = {"median_ns", "order", "role", "selector"}
REPORT_KEYS = {
    "artifact_identity",
    "claim",
    "engines",
    "environment",
    "isa",
    "medians",
    "module_digest",
    "oracle",
    "orders",
    "qemu_identity",
    "raw_rows",
    "runner_identity",
    "samples_per_order",
    "schema",
    "sysroot",
}


class MatrixError(RuntimeError):
    """A fail-closed matrix contract violation."""


def exact_keys(value: dict[str, Any], expected: set[str], label: str) -> None:
    if set(value) != expected:
        raise MatrixError(f"{label} keys changed: {sorted(value)!r}")


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise MatrixError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def canonical_u64(value: Any, label: str, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise MatrixError(f"{label} is not an integer")
    if value < 0 or value > (1 << 64) - 1 or (positive and value == 0):
        raise MatrixError(f"{label} is outside canonical u64")
    return value


def lexical_regular(path: Path, label: str, *, executable: bool = False) -> Path:
    absolute = Path(os.path.abspath(path))
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as error:
        raise MatrixError(f"{label} cannot be resolved: {error}") from error
    if absolute != resolved or absolute.is_symlink() or not absolute.is_file():
        raise MatrixError(f"{label} is not a lexical regular file: {absolute}")
    if executable and not os.access(absolute, os.X_OK):
        raise MatrixError(f"{label} is not executable: {absolute}")
    return absolute


def lexical_directory(path: Path, label: str) -> Path:
    absolute = Path(os.path.abspath(path))
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as error:
        raise MatrixError(f"{label} cannot be resolved: {error}") from error
    if absolute != resolved or absolute.is_symlink() or not absolute.is_dir():
        raise MatrixError(f"{label} is not a lexical directory: {absolute}")
    return absolute


def file_identity(path: Path) -> dict[str, int | str]:
    stat = path.stat()
    return {
        "path": str(path),
        "device": stat.st_dev,
        "inode": stat.st_ino,
        "size": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
    }


def module_digest(data: bytes) -> str:
    mask = (1 << 64) - 1
    lanes = [
        0xCBF29CE484222325,
        0x84222325CBF29CE4,
        0x9E3779B97F4A7C15,
        0x517CC1B727220A95,
    ]
    for index, byte in enumerate(data):
        for lane, value in enumerate(lanes):
            value ^= byte | (((index + lane) << 8) & mask)
            value = (value * (0x00000100000001B3 + (lane << 1))) & mask
            shift = 17 + lane
            lanes[lane] = value ^ (
                (value >> shift) | (value << (64 - shift))
            ) & mask
    for lane, value in enumerate(lanes):
        shift = 11 + lane
        lanes[lane] = value ^ (
            (len(data) << shift) | (len(data) >> (64 - shift))
        ) & mask
    return "".join(f"{value:016x}" for value in lanes)


def verify_module_digest(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise MatrixError(f"{label} is not a canonical ModuleDigest")
    return value


def verify_identity(value: Any, label: str) -> dict[str, int | str]:
    if not isinstance(value, dict):
        raise MatrixError(f"{label} is not an object")
    exact_keys(value, IDENTITY_KEYS, label)
    path = value["path"]
    if not isinstance(path, str) or not path.startswith("/"):
        raise MatrixError(f"{label}.path is not absolute")
    for key in ("device", "inode", "mtime_ns", "size"):
        canonical_u64(value[key], f"{label}.{key}")
    return value


def require_current_identity(
    value: Any, label: str, *, executable: bool = False
) -> Path:
    identity = verify_identity(value, label)
    path = lexical_regular(Path(identity["path"]), label, executable=executable)
    if file_identity(path) != identity:
        raise MatrixError(f"{label} is stale")
    return path


def engine_by_role(role: str) -> dict[str, str]:
    for engine in ENGINES:
        if engine["role"] == role:
            return engine
    raise MatrixError(f"unknown engine role: {role}")


def run_matrix(args: argparse.Namespace) -> None:
    expected_environment = ENVIRONMENTS.get(args.isa)
    if expected_environment is None or args.environment != expected_environment[0]:
        raise MatrixError("ISA/environment identity changed")
    artifact = lexical_regular(args.artifact, "artifact")
    runner = lexical_regular(args.runner, "runner", executable=True)
    artifact_bytes = artifact.read_bytes()
    if not artifact_bytes:
        raise MatrixError("artifact is empty")
    artifact_identity = file_identity(artifact)
    artifact_digest = module_digest(artifact_bytes)
    runner_identity = file_identity(runner)
    qemu_identity = None
    sysroot = None
    prefix: list[str] = []
    if args.environment == "qemu-user":
        if args.qemu is None or args.sysroot is None:
            raise MatrixError("qemu-user requires qemu and sysroot")
        qemu = lexical_regular(args.qemu, "qemu", executable=True)
        sysroot_path = lexical_directory(args.sysroot, "qemu sysroot")
        qemu_identity = file_identity(qemu)
        sysroot = str(sysroot_path)
        prefix = [str(qemu), "-L", sysroot]
    elif args.qemu is not None or args.sysroot is not None:
        raise MatrixError("native execution cannot carry qemu state")

    rows: list[dict[str, Any]] = []
    previous_end = 0
    for order_index, (order_name, roles) in enumerate(ORDERS):
        for pair in range(SAMPLES_PER_ORDER):
            for position, role in enumerate(roles):
                engine = engine_by_role(role)
                command = [
                    *prefix,
                    str(runner),
                    "run",
                    str(artifact),
                    "--engine",
                    engine["selector"],
                ]
                require_current_identity(
                    runner_identity, "runner identity", executable=True
                )
                if qemu_identity is not None:
                    require_current_identity(
                        qemu_identity, "qemu identity", executable=True
                    )
                start = time.monotonic_ns()
                completed = subprocess.run(
                    command,
                    check=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                end = time.monotonic_ns()
                if start < previous_end or end <= start:
                    raise MatrixError("monotonic execution interval is invalid")
                previous_end = end
                if completed.returncode != 0:
                    raise MatrixError(
                        f"{args.isa}/{engine['selector']} exited "
                        f"{completed.returncode}: {completed.stderr!r}"
                    )
                if completed.stdout != ORACLE.encode() or completed.stderr:
                    raise MatrixError(
                        f"{args.isa}/{engine['selector']} oracle changed: "
                        f"stdout={completed.stdout!r} stderr={completed.stderr!r}"
                    )
                if (
                    artifact.read_bytes() != artifact_bytes
                    or file_identity(artifact) != artifact_identity
                ):
                    raise MatrixError("runner changed the shared artifact")
                require_current_identity(
                    runner_identity, "runner identity", executable=True
                )
                if qemu_identity is not None:
                    require_current_identity(
                        qemu_identity, "qemu identity", executable=True
                    )
                rows.append(
                    {
                        "order": order_name,
                        "order_index": order_index,
                        "pair": pair,
                        "position": position,
                        "role": role,
                        "selector": engine["selector"],
                        "engine_identity": engine["identity"],
                        "start_ns": start,
                        "end_ns": end,
                        "elapsed_ns": end - start,
                    }
                )

    medians = []
    for order_name, _roles in ORDERS:
        for engine in ENGINES:
            raw = sorted(
                row["elapsed_ns"]
                for row in rows
                if row["order"] == order_name and row["role"] == engine["role"]
            )
            medians.append(
                {
                    "order": order_name,
                    "role": engine["role"],
                    "selector": engine["selector"],
                    "median_ns": raw[len(raw) // 2],
                }
            )
    report = {
        "schema": SCHEMA,
        "isa": args.isa,
        "environment": args.environment,
        "claim": expected_environment[1],
        "artifact_identity": artifact_identity,
        "module_digest": artifact_digest,
        "runner_identity": runner_identity,
        "qemu_identity": qemu_identity,
        "sysroot": sysroot,
        "oracle": ORACLE,
        "engines": list(ENGINES),
        "samples_per_order": SAMPLES_PER_ORDER,
        "orders": [name for name, _roles in ORDERS],
        "raw_rows": rows,
        "medians": medians,
    }
    validate_report(report)
    report_path = Path(os.path.abspath(args.report))
    if report_path.exists() or report_path.is_symlink():
        raise MatrixError(f"report path already exists: {report_path}")
    lexical_directory(report_path.parent, "report parent")
    report_path.write_text(
        json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def validate_report(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise MatrixError("report is not an object")
    exact_keys(report, REPORT_KEYS, "report")
    expected_environment = ENVIRONMENTS.get(report["isa"])
    if (
        expected_environment is None
        or report["schema"] != SCHEMA
        or report["environment"] != expected_environment[0]
        or report["claim"] != expected_environment[1]
        or report["oracle"] != ORACLE
        or report["engines"] != list(ENGINES)
        or report["samples_per_order"] != SAMPLES_PER_ORDER
        or report["orders"] != [name for name, _roles in ORDERS]
    ):
        raise MatrixError("report authority changed")
    artifact_identity = verify_identity(
        report["artifact_identity"], "artifact identity"
    )
    artifact = require_current_identity(artifact_identity, "artifact identity")
    digest = verify_module_digest(report["module_digest"], "report module digest")
    if module_digest(artifact.read_bytes()) != digest:
        raise MatrixError("report ModuleDigest does not match the exact artifact bytes")
    require_current_identity(
        report["runner_identity"], "runner identity", executable=True
    )
    if report["environment"] == "native":
        if report["qemu_identity"] is not None or report["sysroot"] is not None:
            raise MatrixError("native report carries qemu state")
    else:
        require_current_identity(
            report["qemu_identity"], "qemu identity", executable=True
        )
        if not isinstance(report["sysroot"], str) or not report[
            "sysroot"
        ].startswith("/"):
            raise MatrixError("qemu sysroot is not absolute")
        lexical_directory(Path(report["sysroot"]), "qemu sysroot")

    rows = report["raw_rows"]
    if not isinstance(rows, list):
        raise MatrixError("raw rows are not a list")
    expected_rows = []
    for order_index, (order_name, roles) in enumerate(ORDERS):
        for pair in range(SAMPLES_PER_ORDER):
            for position, role in enumerate(roles):
                engine = engine_by_role(role)
                expected_rows.append(
                    (order_name, order_index, pair, position, role, engine)
                )
    if len(rows) != len(expected_rows):
        raise MatrixError("raw row cardinality changed")
    previous_end = 0
    for index, (row, expected) in enumerate(zip(rows, expected_rows)):
        if not isinstance(row, dict):
            raise MatrixError(f"raw row {index} is not an object")
        exact_keys(row, ROW_KEYS, f"raw row {index}")
        order_name, order_index, pair, position, role, engine = expected
        actual_order_index = canonical_u64(
            row["order_index"], f"raw row {index} order index"
        )
        actual_pair = canonical_u64(row["pair"], f"raw row {index} pair")
        actual_position = canonical_u64(
            row["position"], f"raw row {index} position"
        )
        if (
            row["order"] != order_name
            or actual_order_index != order_index
            or actual_pair != pair
            or actual_position != position
            or row["role"] != role
            or row["selector"] != engine["selector"]
            or row["engine_identity"] != engine["identity"]
        ):
            raise MatrixError(f"raw row {index} identity/order changed")
        start = canonical_u64(row["start_ns"], f"raw row {index} start", positive=True)
        end = canonical_u64(row["end_ns"], f"raw row {index} end", positive=True)
        elapsed = canonical_u64(
            row["elapsed_ns"], f"raw row {index} elapsed", positive=True
        )
        if start < previous_end or end <= start or elapsed != end - start:
            raise MatrixError(f"raw row {index} monotonic interval changed")
        previous_end = end

    medians = report["medians"]
    if not isinstance(medians, list) or len(medians) != len(ORDERS) * len(ENGINES):
        raise MatrixError("median cardinality changed")
    expected_medians = []
    for order_name, _roles in ORDERS:
        for engine in ENGINES:
            raw = sorted(
                row["elapsed_ns"]
                for row in rows
                if row["order"] == order_name and row["role"] == engine["role"]
            )
            expected_medians.append((order_name, engine, raw[len(raw) // 2]))
    for index, (median, expected) in enumerate(zip(medians, expected_medians)):
        if not isinstance(median, dict):
            raise MatrixError(f"median {index} is not an object")
        exact_keys(median, MEDIAN_KEYS, f"median {index}")
        order_name, engine, value = expected
        if median != {
            "order": order_name,
            "role": engine["role"],
            "selector": engine["selector"],
            "median_ns": value,
        }:
            raise MatrixError(f"median {index} is not raw-derived")
    return report


def parse_report(text: str) -> dict[str, Any]:
    try:
        value = json.loads(text, object_pairs_hook=strict_object)
    except json.JSONDecodeError as error:
        raise MatrixError(f"matrix report is not strict JSON: {error}") from error
    return validate_report(value)


def load_report(path: Path) -> dict[str, Any]:
    regular = lexical_regular(path, "matrix report")
    try:
        text = regular.read_text(encoding="utf-8")
    except UnicodeError as error:
        raise MatrixError(f"matrix report is not strict UTF-8: {error}") from error
    return parse_report(text)


def expect_rejected(report: dict[str, Any], mutate: Any, label: str) -> None:
    forged = copy.deepcopy(report)
    mutate(forged)
    try:
        validate_report(forged)
    except MatrixError:
        return
    raise MatrixError(f"negative control passed: {label}")


def negative_controls(report: dict[str, Any]) -> None:
    controls = (
        (lambda value: value.__setitem__("unexpected", 1), "extra top-level key"),
        (lambda value: value["raw_rows"].append(value["raw_rows"][-1]), "duplicate row"),
        (
            lambda value: value["raw_rows"][0].__setitem__("engine_identity", "forged"),
            "forged engine identity",
        ),
        (
            lambda value: value["raw_rows"][0].__setitem__(
                "end_ns", value["raw_rows"][0]["start_ns"]
            ),
            "non-positive interval",
        ),
        (
            lambda value: value["raw_rows"][0].__setitem__("order_index", False),
            "boolean row index",
        ),
        (
            lambda value: value["medians"][0].__setitem__(
                "median_ns", value["medians"][0]["median_ns"] + 1
            ),
            "forged median",
        ),
        (
            lambda value: value.__setitem__("module_digest", "0" * 64),
            "forged ModuleDigest",
        ),
        (
            lambda value: value["runner_identity"].__setitem__(
                "size", value["runner_identity"]["size"] + 1
            ),
            "forged runner identity",
        ),
    )
    for mutate, label in controls:
        expect_rejected(report, mutate, label)
    if report["qemu_identity"] is not None:
        expect_rejected(
            report,
            lambda value: value["qemu_identity"].__setitem__(
                "inode", value["qemu_identity"]["inode"] + 1
            ),
            "forged qemu identity",
        )
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":"))
    duplicate = encoded.replace(
        '"schema":', '"schema":"forged","schema":', 1
    )
    try:
        parse_report(duplicate)
    except MatrixError:
        pass
    else:
        raise MatrixError("negative control passed: duplicate JSON key")


def validate_aggregate(
    reports: list[dict[str, Any]],
    expected_artifact: dict[str, int | str],
    expected_digest: str,
) -> None:
    if len(reports) != len(ENVIRONMENTS):
        raise MatrixError("matrix report cardinality changed")
    by_isa = {report["isa"]: report for report in reports}
    if set(by_isa) != set(ENVIRONMENTS) or len(by_isa) != len(reports):
        raise MatrixError("matrix ISA identity changed or duplicated")
    if any(report["artifact_identity"] != expected_artifact for report in reports):
        raise MatrixError("matrix reports do not bind the same current artifact")
    if any(report["module_digest"] != expected_digest for report in reports):
        raise MatrixError("matrix reports do not bind the same ModuleDigest")


def verify_matrix(args: argparse.Namespace) -> None:
    artifact = lexical_regular(args.artifact, "artifact")
    reports = [load_report(path) for path in args.report]
    expected_artifact = file_identity(artifact)
    expected_digest = module_digest(artifact.read_bytes())
    validate_aggregate(reports, expected_artifact, expected_digest)
    if args.negative_controls:
        for report in reports:
            negative_controls(report)
        forged = copy.deepcopy(reports)
        forged[0]["artifact_identity"]["size"] += 1
        try:
            validate_aggregate(forged, expected_artifact, expected_digest)
        except MatrixError:
            pass
        else:
            raise MatrixError("negative control passed: forged artifact identity")
        forged = copy.deepcopy(reports)
        forged[0]["module_digest"] = "0" * 64
        try:
            validate_aggregate(forged, expected_artifact, expected_digest)
        except MatrixError:
            pass
        else:
            raise MatrixError("negative control passed: forged ModuleDigest")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    subparsers = result.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run")
    run.add_argument("--artifact", type=Path, required=True)
    run.add_argument("--environment", choices=("native", "qemu-user"), required=True)
    run.add_argument("--isa", choices=tuple(ENVIRONMENTS), required=True)
    run.add_argument("--qemu", type=Path)
    run.add_argument("--report", type=Path, required=True)
    run.add_argument("--runner", type=Path, required=True)
    run.add_argument("--sysroot", type=Path)
    run.set_defaults(action=run_matrix)
    verify = subparsers.add_parser("verify")
    verify.add_argument("--artifact", type=Path, required=True)
    verify.add_argument("--negative-controls", action="store_true")
    verify.add_argument("--report", type=Path, action="append", required=True)
    verify.set_defaults(action=verify_matrix)
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        args.action(args)
    except MatrixError as error:
        raise SystemExit(f"cross-ISA matrix error: {error}") from error
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
