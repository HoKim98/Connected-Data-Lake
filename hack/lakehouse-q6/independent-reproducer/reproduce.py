#!/usr/bin/env python3
"""Independent, fail-closed reproduction of the registered LAKEHOUSE capture.

This program is intentionally standard-library-only.  Its scientific inputs are
the run sheet, evidence contract, field dictionary, pre-registration, binding
schema, and immutable raw evidence.  It neither imports nor executes the primary
analysis implementation and it accepts no primary-analysis artifact.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, ROUND_CEILING, ROUND_HALF_EVEN, localcontext
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit


BIN_NS = 100_000_000
MAX_SAMPLE_GAP_NS = 250_000_000
NSEC_PER_SECOND = 1_000_000_000
BYTES_PER_GIB = 1 << 30
BYTES_PER_KIB = 1 << 10
T_975_DF5 = Decimal("2.570581835636314")
PATH_A = "A-compute-pulls-data"
PATH_B = "B-wasm-serial"
PATH_C = "C-wasm-batch"
PATH_EDMA = "C-wasm-edma"
CORE_ORDERS = ((PATH_B, PATH_C), (PATH_C, PATH_B)) * 3
PRACTICAL_ORDERS = (
    (PATH_A, PATH_B, PATH_C),
    (PATH_B, PATH_C, PATH_A),
    (PATH_C, PATH_A, PATH_B),
    (PATH_C, PATH_B, PATH_A),
    (PATH_A, PATH_C, PATH_B),
    (PATH_B, PATH_A, PATH_C),
)
CONDITION_ORDER = (
    ("core", PATH_B),
    ("core", PATH_C),
    ("practical", PATH_A),
    ("practical", PATH_B),
    ("practical", PATH_C),
)
R10_ORDERS = ((PATH_A, PATH_EDMA), (PATH_EDMA, PATH_A)) * 3
REQUIRED_RAW_CHECKS = {
    "run_sheet_match",
    "fixed_hosts",
    "direct_pod_ip",
    "no_service",
    "no_snat",
    "no_dnat",
    "eth0_counter",
    "route_to_100g_master",
    "warmup_atomic_complete",
    "warmup_immediate",
    "warmup_separate_process",
    "warmup_same_path",
    "end_to_end_boundary_order",
    "sample_sequence_valid",
    "sample_gap_valid",
    "counters_valid",
    "no_unrelated_flow",
    "scalar_equal",
    "bc_operation_contract_valid",
    "process_success",
    "round_ledger_opened",
    "packet_classification",
}
R09_REQUIRED_CAPTURE_CHECKS = {
    "thirty_unique_records",
    "all_records_complete",
    "all_records_admitted",
    "all_round_ledgers_present",
    "all_rounds_within_limit",
    "fixed_route_all_records",
    "scalar_equivalence",
    "bc_operation_identity",
    "sample_contract_all_records",
    "opening_gate_resolved",
    "resource_isolation",
    "environment_freeze",
    "no_restart_migration_remount",
    "frozen_oracle",
}
R10_REQUIRED_CAPTURE_CHECKS = (
    R09_REQUIRED_CAPTURE_CHECKS
    - {"thirty_unique_records", "bc_operation_identity"}
    | {"twelve_unique_records", "offload_operation_identity"}
)
REQUIRED_CAPTURE_CHECKS = R09_REQUIRED_CAPTURE_CHECKS
R09_REQUIRED_BINDINGS = (
    "AbstractResultSentence",
    "BandwidthTimeMax",
    "BandwidthYMax",
    "ConventionalBandwidthCoordinates",
    "SerialBandwidthCoordinates",
    "BatchBandwidthCoordinates",
    "ConventionalMeanCompletion",
    "SerialMeanCompletion",
    "BatchMeanCompletion",
    "ConventionalMeanTraffic",
    "SerialMeanTraffic",
    "BatchMeanTraffic",
    "FigureResultCaption",
    "PracticalResultRows",
    "CoreContrastRow",
    "NetworkResultParagraph",
    "StorageResultSentence",
    "DiscussionResultParagraph",
    "ConclusionResultSentence",
)
R10_REQUIRED_BINDINGS = (
    "AbstractResultSentence",
    "BandwidthTimeMax",
    "BandwidthYMax",
    "ConventionalBandwidthCoordinates",
    "OffloadBandwidthCoordinates",
    "ConventionalMeanCompletion",
    "OffloadMeanCompletion",
    "ConventionalMeanTraffic",
    "OffloadMeanTraffic",
    "FigureResultCaption",
    "PracticalResultRows",
    "NetworkResultParagraph",
    "StorageResultSentence",
    "DiscussionResultParagraph",
    "ConclusionResultSentence",
)
R09_AUXILIARY_BINDINGS = (
    "SerialTrafficDifferenceMeanGiB",
    "CompleteTrafficDifferenceMeanGiB",
    "CompleteElapsedDifferenceMeanSeconds",
    "CoreElapsedDifferenceMeanSeconds",
    "CoreSerialMeanElapsedSeconds",
    "CoreBatchMeanElapsedSeconds",
)
R10_AUXILIARY_BINDINGS: tuple[str, ...] = ()
# Backward-compatible public registries for the legacy r09 tests and callers.
REQUIRED_BINDINGS = R09_REQUIRED_BINDINGS
AUXILIARY_BINDINGS = R09_AUXILIARY_BINDINGS
CODING_CHARGE_LABELS = (
    "- Coding charge:",
    "- Total coding charged:",
    "- Coding charged:",
    "- Coding-dominant interval charged:",
)
RFC3339_UTC_Z = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$"
)
FINITE_NUMBER = re.compile(
    r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$"
)


class ReproductionError(RuntimeError):
    """A fail-closed input, evidence, or calculation error."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ReproductionError(message)


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def json_bytes(document: Any) -> bytes:
    return (
        json.dumps(
            document,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scalar_state(document: Mapping[str, Any], label: str) -> None:
    require(document.get("complete") is True, f"{label}: incomplete")
    require(document.get("admitted") is True, f"{label}: not admitted")
    require(document.get("admission_failures") == [], f"{label}: failures")


def integer(value: Any, label: str) -> int:
    require(isinstance(value, int) and not isinstance(value, bool), label)
    return value


def finite_number(value: Any, label: str) -> float:
    require(
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value)),
        label,
    )
    return float(value)


class InputReader:
    """Reads confined regular files and records every exact input identity."""

    def __init__(self) -> None:
        self.manifest: dict[str, dict[str, Any]] = {}

    def bytes(self, path: Path, label: str) -> bytes:
        require(path.is_file() and not path.is_symlink(), f"{label}: not regular")
        data = path.read_bytes()
        require(data, f"{label}: empty")
        resolved = str(path.resolve())
        identity = {"sha256": sha256(data), "size_bytes": len(data)}
        previous = self.manifest.setdefault(resolved, identity)
        require(previous == identity, f"{label}: input changed during read")
        return data

    def json(self, path: Path, label: str) -> dict[str, Any]:
        try:
            value = json.loads(
                self.bytes(path, label),
                object_pairs_hook=strict_object,
                parse_constant=lambda token: (_ for _ in ()).throw(
                    ReproductionError(f"{label}: invalid number {token}")
                ),
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ReproductionError(f"{label}: invalid JSON: {error}") from error
        require(isinstance(value, dict), f"{label}: root is not object")
        return value

    def confined_bytes(self, root: Path, relative: str, label: str) -> bytes:
        require(isinstance(relative, str) and relative, f"{label}: empty path")
        relative_path = Path(relative)
        require(
            not relative_path.is_absolute()
            and all(part not in {"", ".", ".."} for part in relative_path.parts),
            f"{label}: unsafe relative path",
        )
        candidate = root / relative_path
        resolved_root = root.resolve()
        resolved = candidate.resolve()
        require(
            resolved.parent == resolved_root or resolved_root in resolved.parents,
            f"{label}: path escapes root",
        )
        cursor = root
        for part in relative_path.parts:
            cursor = cursor / part
            require(not cursor.is_symlink(), f"{label}: symbolic-link component")
        return self.bytes(candidate, label)

    def confined_json(self, root: Path, relative: str, label: str) -> dict[str, Any]:
        require(isinstance(relative, str), f"{label}: path type")
        candidate = root / relative
        require(candidate.suffix == ".json", f"{label}: not JSON")
        try:
            value = json.loads(
                self.confined_bytes(root, relative, label),
                object_pairs_hook=strict_object,
                parse_constant=lambda token: (_ for _ in ()).throw(
                    ReproductionError(f"{label}: invalid number {token}")
                ),
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ReproductionError(f"{label}: invalid JSON: {error}") from error
        require(isinstance(value, dict), f"{label}: root is not object")
        return value


@dataclass(frozen=True)
class RunRow:
    global_order: int
    record_id: str
    experiment: str
    cycle: int
    position: int
    path: str
    max_in_flight_depth: int | None
    warmup_id: str


@dataclass(frozen=True)
class Sample:
    sequence: int
    monotonic_ns: int
    rx_bytes: int
    tx_bytes: int


@dataclass
class Record:
    row: RunRow
    elapsed_ns: int
    traffic_bytes: int
    samples: list[Sample]
    scalar: tuple[str, int, int]
    expected_ranges: tuple[tuple[int, str, int, int], ...]
    submitted_ranges: tuple[tuple[int, str, int, int], ...] | None
    operation_without_depth: Any
    max_in_flight_depth: int | None
    warmup_completed_ns: int
    timed_process_started_ns: int
    measurement_start_ns: int
    measurement_end_ns: int


@dataclass(frozen=True)
class Estimate:
    n: int
    mean: Decimal
    sample_sd: Decimal
    ci_low: Decimal
    ci_high: Decimal

    def projection(self) -> dict[str, Any]:
        return {
            "n": self.n,
            "mean": float(self.mean),
            "sample_sd_ddof1": float(self.sample_sd),
            "ci95_low": float(self.ci_low),
            "ci95_high": float(self.ci_high),
        }


@dataclass(frozen=True)
class ParsedCaptureLedger:
    start_utc: str
    end_utc: str
    start_utc_order: tuple[datetime, Fraction]
    end_utc_order: tuple[datetime, Fraction]
    start_monotonic_seconds: Decimal
    end_monotonic_seconds: Decimal
    coding_charge_seconds: Decimal
    exempt_experiment_runtime_seconds: Decimal
    background_handoff: bool
    result_access_deferred: bool


def read_run_sheet(reader: InputReader, path: Path) -> list[RunRow]:
    data = reader.bytes(path, "run sheet").decode("utf-8")
    rows: list[RunRow] = []
    parsed = csv.DictReader(data.splitlines())
    expected_columns = {
        "global_order",
        "record_id",
        "experiment",
        "cycle",
        "position",
        "path",
        "max_in_flight_depth",
        "warmup_id",
    }
    require(set(parsed.fieldnames or ()) == expected_columns, "run-sheet columns")
    for raw in parsed:
        depth_text = raw["max_in_flight_depth"]
        rows.append(
            RunRow(
                global_order=int(raw["global_order"]),
                record_id=raw["record_id"],
                experiment=raw["experiment"],
                cycle=int(raw["cycle"]),
                position=int(raw["position"]),
                path=raw["path"],
                max_in_flight_depth=int(depth_text) if depth_text else None,
                warmup_id=raw["warmup_id"],
            )
        )
    validate_schedule(rows)
    return rows


def validate_schedule(rows: Sequence[RunRow]) -> None:
    if len(rows) == 12:
        validate_schedule_r10(rows)
        return
    validate_schedule_r09(rows)


def validate_schedule_r09(rows: Sequence[RunRow]) -> None:
    require(len(rows) == 30, "schedule must contain thirty rows")
    require([row.global_order for row in rows] == list(range(1, 31)), "global order")
    require(len({row.record_id for row in rows}) == 30, "duplicate record id")
    require(len({row.warmup_id for row in rows}) == 30, "duplicate warmup id")
    grouped: dict[tuple[str, int], list[RunRow]] = defaultdict(list)
    for row in rows:
        grouped[(row.experiment, row.cycle)].append(row)
        if row.path == PATH_A:
            require(row.max_in_flight_depth is None, "A depth")
        elif row.path == PATH_B:
            require(row.max_in_flight_depth == 1, "B depth")
        elif row.path == PATH_C:
            require(row.max_in_flight_depth == 8, "C depth")
        else:
            raise ReproductionError("unknown path")
    expected: list[tuple[str, int, int, str]] = []
    for cycle, order in enumerate(CORE_ORDERS, 1):
        expected.extend(("core", cycle, position, path) for position, path in enumerate(order, 1))
    for cycle, order in enumerate(PRACTICAL_ORDERS, 1):
        expected.extend(
            ("practical", cycle, position, path)
            for position, path in enumerate(order, 1)
        )
    actual = [(row.experiment, row.cycle, row.position, row.path) for row in rows]
    require(actual == expected, "registered schedule order")
    require(set(grouped) == {(e, c) for e in ("core", "practical") for c in range(1, 7)}, "cycle set")


def validate_schedule_r10(rows: Sequence[RunRow]) -> None:
    require(len(rows) == 12, "r10 schedule must contain twelve rows")
    require([row.global_order for row in rows] == list(range(1, 13)), "r10 global order")
    require(len({row.record_id for row in rows}) == 12, "duplicate r10 record id")
    require(len({row.warmup_id for row in rows}) == 12, "duplicate r10 warmup id")
    for index, row in enumerate(rows):
        cycle = index // 2 + 1
        position = index % 2 + 1
        path = R10_ORDERS[cycle - 1][position - 1]
        require(row.experiment == "practical", "r10 experiment")
        require((row.cycle, row.position, row.path) == (cycle, position, path), "registered r10 schedule order")
        suffix = "A" if path == PATH_A else "C"
        identity = f"network-c{cycle:02d}-p{position}-{suffix}"
        require(row.record_id == f"R{row.global_order:03d}-{identity}", "registered r10 record id")
        require(row.warmup_id == f"W{row.global_order:03d}-{identity}", "registered r10 warmup id")
        expected_depth = None if path == PATH_A else 8
        require(row.max_in_flight_depth == expected_depth, "registered r10 depth")


def exact_json_names(directory: Path, expected: set[str], label: str) -> None:
    require(directory.is_dir() and not directory.is_symlink(), f"{label}: directory")
    names: set[str] = set()
    for entry in directory.iterdir():
        require(entry.is_file() and not entry.is_symlink(), f"{label}: non-file")
        if entry.name.endswith(".partial"):
            continue
        require(entry.suffix == ".json", f"{label}: unexpected file {entry.name}")
        names.add(entry.name)
    require(names == expected, f"{label}: final file set differs")


def ledger_text(text: str, label: str) -> str:
    matches = [line.removeprefix(label) for line in text.splitlines() if line.startswith(label)]
    require(len(matches) == 1, f"ledger must contain exactly one {label}; observed {len(matches)}")
    value = matches[0].strip()
    if len(value) >= 2 and value.startswith("`") and value.endswith("`"):
        value = value[1:-1]
    require(bool(value), f"ledger field {label} is empty")
    return value


def ledger_status_is_closed(value: str) -> bool:
    if value == "closed":
        return True
    match = re.fullmatch(r"Round ([0-9]+) (closed(?:;.*)?)", value)
    return match is not None and (
        match.group(2) == "closed" or match.group(2).startswith("closed;")
    )


def decimal_number(value: Any, label: str) -> Decimal:
    require(isinstance(value, str) and FINITE_NUMBER.fullmatch(value) is not None, label)
    number = Decimal(value)
    require(number.is_finite(), label)
    return number


def ledger_number_value(value: str, label: str) -> Decimal:
    tokens = re.split(r"[ \t\r\n\v\f]+", value)
    require(
        len(tokens) == 2 and tokens[0] and tokens[1] == "s",
        f"ledger number at {label} must be exactly '<number> s'",
    )
    return decimal_number(tokens[0], f"invalid ledger number at {label}")


def ledger_number(text: str, label: str) -> Decimal:
    return ledger_number_value(ledger_text(text, label), label)


def ledger_number_any(text: str, labels: Sequence[str]) -> Decimal:
    observed = [
        label
        for label in labels
        for line in text.splitlines()
        if line.startswith(label)
    ]
    require(
        len(observed) == 1,
        f"ledger must contain exactly one registered charged-time label; observed {len(observed)}",
    )
    return ledger_number(text, observed[0])


def ledger_yes(text: str, label: str) -> bool:
    value = ledger_text(text, label)
    require(value in {"yes", "no"}, f"ledger has malformed yes/no value at {label}")
    return value == "yes"


def parse_rfc3339_utc_z(value: str, label: str) -> tuple[datetime, Fraction]:
    match = RFC3339_UTC_Z.fullmatch(value)
    require(match is not None, f"{label} is not an RFC3339 UTC Z timestamp")
    year, month, day, hour, minute, second = (
        int(match.group(index)) for index in range(1, 7)
    )
    try:
        base = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError as error:
        raise ReproductionError(
            f"{label} is not an RFC3339 UTC Z timestamp: {error}"
        ) from error
    digits = match.group(7) or ""
    fraction = Fraction(int(digits), 10 ** len(digits)) if digits else Fraction()
    return base, fraction


def capture_decimal(value: Any, label: str) -> Decimal:
    require(
        isinstance(value, (int, float)) and not isinstance(value, bool),
        f"{label}: capture number",
    )
    number = Decimal(str(value))
    require(number.is_finite(), f"{label}: non-finite capture number")
    return number


def validate_capture_ledger_entry(
    entry: Mapping[str, Any],
    text: str,
    previous_end_utc: tuple[datetime, Fraction] | None = None,
    previous_end_monotonic: Decimal | None = None,
) -> ParsedCaptureLedger:
    label = f"ledger {entry.get('round_id')}"
    require(
        ledger_status_is_closed(ledger_text(text, "- Status:")),
        f"{label}: status is not explicitly closed",
    )
    start_utc = ledger_text(text, "- Start UTC:")
    end_utc = ledger_text(text, "- End UTC:")
    start_utc_order = parse_rfc3339_utc_z(start_utc, f"{label}: start UTC")
    end_utc_order = parse_rfc3339_utc_z(end_utc, f"{label}: end UTC")
    start_monotonic = ledger_number(text, "- Start monotonic time:")
    end_monotonic = ledger_number(text, "- End monotonic time:")
    coding_charge = ledger_number_any(text, CODING_CHARGE_LABELS)
    experiment_runtime = ledger_number(text, "- Exempt experiment runtime:")
    background_handoff = ledger_yes(text, "- Background workload handed off:")
    result_access_deferred = ledger_yes(
        text, "- Background result access deferred to a later round:"
    )

    require(start_utc_order <= end_utc_order, f"{label}: reversed UTC interval")
    require(start_monotonic > 0, f"{label}: non-positive monotonic start")
    require(start_monotonic <= end_monotonic, f"{label}: reversed monotonic interval")
    require(
        previous_end_utc is None or start_utc_order >= previous_end_utc,
        f"{label}: UTC rounds are not chronological",
    )
    require(
        previous_end_monotonic is None or start_monotonic >= previous_end_monotonic,
        f"{label}: monotonic rounds are not chronological",
    )
    require(Decimal(0) <= coding_charge <= Decimal(3600), f"{label}: coding charge")
    require(experiment_runtime >= 0, f"{label}: experiment runtime")
    require(
        not background_handoff or result_access_deferred,
        f"{label}: handoff result was not deferred",
    )

    capture_start_utc = entry.get("start_utc")
    capture_end_utc = entry.get("end_utc")
    require(
        isinstance(capture_start_utc, str) and capture_start_utc == start_utc,
        f"{label}: start UTC differs from CAPTURE",
    )
    require(
        isinstance(capture_end_utc, str) and capture_end_utc == end_utc,
        f"{label}: end UTC differs from CAPTURE",
    )
    for field, observed in (
        ("start_monotonic_seconds", start_monotonic),
        ("end_monotonic_seconds", end_monotonic),
        ("coding_charge_seconds", coding_charge),
        ("exempt_experiment_runtime_seconds", experiment_runtime),
    ):
        require(
            capture_decimal(entry.get(field), f"{label}: {field}") == observed,
            f"{label}: {field} differs from CAPTURE",
        )
    require(
        isinstance(entry.get("background_handoff"), bool)
        and entry.get("background_handoff") is background_handoff,
        f"{label}: background_handoff differs from CAPTURE",
    )
    require(
        isinstance(entry.get("result_access_deferred"), bool)
        and entry.get("result_access_deferred") is result_access_deferred,
        f"{label}: result_access_deferred differs from CAPTURE",
    )

    return ParsedCaptureLedger(
        start_utc=start_utc,
        end_utc=end_utc,
        start_utc_order=start_utc_order,
        end_utc_order=end_utc_order,
        start_monotonic_seconds=start_monotonic,
        end_monotonic_seconds=end_monotonic,
        coding_charge_seconds=coding_charge,
        exempt_experiment_runtime_seconds=experiment_runtime,
        background_handoff=background_handoff,
        result_access_deferred=result_access_deferred,
    )


def measurement_invocation_round_ids(rounds: Any) -> set[str]:
    require(isinstance(rounds, list) and rounds, "capture rounds")
    allowed_phases = {
        "materialization",
        "deployment",
        "opening",
        "freeze",
        "measurement",
        "final-capture-closure",
    }
    all_ids: set[str] = set()
    measurement_ids: set[str] = set()
    for entry in rounds:
        require(isinstance(entry, dict), "capture round entry")
        round_id = entry.get("round_id")
        phase = entry.get("phase")
        require(isinstance(round_id, str) and round_id, "capture round ID")
        require(round_id not in all_ids, "duplicate capture round")
        require(phase in allowed_phases, "capture phase")
        all_ids.add(round_id)
        if phase == "measurement":
            measurement_ids.add(round_id)
    return measurement_ids


def range_sequence(value: Any, label: str) -> tuple[tuple[int, str, int, int], ...]:
    require(isinstance(value, list) and value, f"{label}: empty range sequence")
    result: list[tuple[int, str, int, int]] = []
    for index, item in enumerate(value):
        require(isinstance(item, dict), f"{label}: range object")
        ordinal = integer(item.get("ordinal"), f"{label}: ordinal")
        file_name = item.get("file")
        offset = integer(item.get("offset_bytes"), f"{label}: offset")
        length = integer(item.get("length_bytes"), f"{label}: length")
        require(ordinal == index, f"{label}: noncontiguous ordinal")
        require(isinstance(file_name, str) and file_name, f"{label}: file")
        require(offset >= 0 and length > 0, f"{label}: invalid range")
        result.append((ordinal, file_name, offset, length))
    return tuple(result)


def endpoint_port(endpoint: str) -> tuple[str, int]:
    parsed = urlsplit(endpoint)
    require(parsed.hostname is not None and parsed.port is not None, "endpoint literal")
    return parsed.hostname, parsed.port


def validate_flow(
    flow: Mapping[str, Any],
    label: str,
    phase: str,
    identity: str,
    start_ns: int,
    end_ns: int,
    ifindex: int,
    path: str,
    frozen: Mapping[str, Any],
) -> None:
    require(flow.get("schema_version") == "lakehouse.flow-guard.v4", f"{label}: schema")
    scalar_state(flow, label)
    require(flow.get("phase") == phase and flow.get("record_id") == identity, f"{label}: identity")
    require(flow.get("interface") == "eth0", f"{label}: interface")
    require(integer(flow.get("ifindex"), f"{label}: ifindex") == ifindex, f"{label}: ifindex mismatch")
    require(integer(flow.get("start_monotonic_ns"), f"{label}: start") == start_ns, f"{label}: start mismatch")
    require(integer(flow.get("end_monotonic_ns"), f"{label}: end") == end_ns and end_ns > start_ns, f"{label}: end mismatch")
    require(flow.get("capture_source") == "linux-af-packet-sock-raw-eth0", f"{label}: source")
    require(flow.get("capture_complete") is True, f"{label}: capture")
    require(integer(flow.get("capture_drops"), f"{label}: drops") == 0, f"{label}: drops")
    captured = integer(flow.get("captured_packets"), f"{label}: captured")
    processed = integer(flow.get("processed_packets"), f"{label}: processed")
    require(captured > 0 and captured == processed, f"{label}: capture accounting")
    window_total = sum(
        integer(flow.get(name), f"{label}: {name}")
        for name in (
            "in_window_packets",
            "pre_window_packets",
            "post_window_packets",
            "ambiguous_window_packets",
            "timestamp_error_packets",
        )
    )
    require(window_total == captured, f"{label}: window partition")
    require(flow.get("ambiguous_window_packets") == 0, f"{label}: ambiguous")
    timestamp_parts = sum(
        integer(flow.get(name), f"{label}: {name}")
        for name in (
            "timestamp_missing_packets",
            "timestamp_duplicate_packets",
            "timestamp_malformed_packets",
            "control_truncated_packets",
        )
    )
    require(timestamp_parts == flow.get("timestamp_error_packets") == 0, f"{label}: timestamps")
    require(flow.get("clock_alignment_valid") is True, f"{label}: clock")
    classification = flow.get("packet_classification")
    require(isinstance(classification, dict), f"{label}: classification")
    allowed_count = integer(classification.get("allowed_ipv4_tcp_transport_packets"), f"{label}: allowed")
    control_count = integer(classification.get("non_application_control_packets"), f"{label}: control")
    rejected_count = integer(classification.get("rejected_packets"), f"{label}: rejected")
    require(control_count == 0 and rejected_count == 0, f"{label}: non-data packets")
    require(classification.get("non_application_control_by_type") == [], f"{label}: controls")
    require(classification.get("rejected_by_reason") == [], f"{label}: rejections")
    require(allowed_count == flow.get("in_window_packets"), f"{label}: in-window accounting")
    observed = flow.get("observed_flows")
    require(isinstance(observed, list) and observed, f"{label}: observed flows")
    require(all(isinstance(item, dict) for item in observed), f"{label}: flow object")
    require(sum(integer(item.get("packet_count"), f"{label}: packets") for item in observed) == allowed_count, f"{label}: flow sum")
    network = frozen["network"]
    storage_ip = network["storage_pod_ip"]
    s3_ip, s3_port = endpoint_port(network["s3_endpoint"])
    result_ip, result_port = endpoint_port(network["result_return_endpoint"])
    require(s3_ip == result_ip == storage_ip, f"{label}: endpoint IP")
    expected_roles = [("s3", storage_ip, s3_port)] if path == PATH_A else [
        ("s3-planning", storage_ip, s3_port),
        ("result-return", storage_ip, result_port),
    ]
    peers = flow.get("allowed_peers")
    require(isinstance(peers, list), f"{label}: allowed peers")
    require(all(isinstance(item, dict) for item in peers), f"{label}: peer object")
    require(
        [(item.get("role"), item.get("peer_ip"), item.get("peer_port")) for item in peers]
        == expected_roles,
        f"{label}: allowed peers",
    )
    observed_endpoints = set()
    for item in observed:
        require(str(item.get("transport", "")).lower() == "tcp", f"{label}: transport")
        endpoint = (item.get("peer_ip"), item.get("peer_port"))
        require(endpoint in {(ip, port) for _, ip, port in expected_roles}, f"{label}: peer")
        observed_endpoints.add(endpoint)
    require(observed_endpoints == {(ip, port) for _, ip, port in expected_roles}, f"{label}: missing peer")
    require(flow.get("no_unrelated_flow") is True, f"{label}: unrelated flow")


def validate_samples(raw: Mapping[str, Any], row: RunRow) -> tuple[int, int, list[Sample]]:
    measurement = raw.get("measurement")
    require(isinstance(measurement, dict), f"{row.record_id}: measurement")
    require(measurement.get("clock") == "CLOCK_MONOTONIC", f"{row.record_id}: clock")
    require(measurement.get("sample_target_period_ns") == BIN_NS, f"{row.record_id}: sample period")
    require(measurement.get("max_sample_gap_ns") == MAX_SAMPLE_GAP_NS, f"{row.record_id}: max gap")
    start = measurement.get("start")
    end = measurement.get("end")
    raw_samples = measurement.get("samples")
    require(isinstance(start, dict) and isinstance(end, dict), f"{row.record_id}: boundary")
    require(isinstance(raw_samples, list) and len(raw_samples) >= 2, f"{row.record_id}: samples")
    samples = [
        Sample(
            integer(item.get("sequence"), f"{row.record_id}: sequence"),
            integer(item.get("monotonic_ns"), f"{row.record_id}: time"),
            integer(item.get("rx_bytes"), f"{row.record_id}: rx"),
            integer(item.get("tx_bytes"), f"{row.record_id}: tx"),
        )
        for item in raw_samples
    ]
    require([item.sequence for item in samples] == list(range(len(samples))), f"{row.record_id}: sequence")
    for left, right in zip(samples, samples[1:]):
        require(0 < right.monotonic_ns - left.monotonic_ns <= MAX_SAMPLE_GAP_NS, f"{row.record_id}: gap")
        require(right.rx_bytes >= left.rx_bytes and right.tx_bytes >= left.tx_bytes, f"{row.record_id}: counters")
    require(
        (start.get("sequence"), start.get("monotonic_ns"), start.get("rx_bytes"), start.get("tx_bytes"))
        == (samples[0].sequence, samples[0].monotonic_ns, samples[0].rx_bytes, samples[0].tx_bytes),
        f"{row.record_id}: start tuple",
    )
    require(
        (end.get("sequence"), end.get("monotonic_ns"), end.get("rx_bytes"), end.get("tx_bytes"))
        == (samples[-1].sequence, samples[-1].monotonic_ns, samples[-1].rx_bytes, samples[-1].tx_bytes),
        f"{row.record_id}: end tuple",
    )
    elapsed = samples[-1].monotonic_ns - samples[0].monotonic_ns
    rx_delta = samples[-1].rx_bytes - samples[0].rx_bytes
    tx_delta = samples[-1].tx_bytes - samples[0].tx_bytes
    traffic = rx_delta + tx_delta
    require(measurement.get("elapsed_ns") == elapsed, f"{row.record_id}: stored elapsed")
    require(measurement.get("rx_delta_bytes") == rx_delta, f"{row.record_id}: stored rx")
    require(measurement.get("tx_delta_bytes") == tx_delta, f"{row.record_id}: stored tx")
    require(measurement.get("traffic_bytes") == traffic, f"{row.record_id}: stored traffic")
    result = raw.get("result")
    require(isinstance(result, dict), f"{row.record_id}: result")
    require(result.get("scalar_arrival_monotonic_ns") == samples[-1].monotonic_ns, f"{row.record_id}: arrival")
    return elapsed, traffic, samples


def remove_depth(operation: Mapping[str, Any]) -> dict[str, Any]:
    copied = json.loads(json.dumps(operation))
    copied.pop("max_in_flight_depth", None)
    return copied


def operation_without_transport_schedule(operation: Mapping[str, Any]) -> dict[str, Any]:
    copied = json.loads(json.dumps(operation))
    copied.pop("submission_sequence", None)
    return copied


def validate_record(
    reader: InputReader,
    evidence_root: Path,
    row: RunRow,
    raw: Mapping[str, Any],
    frozen: Mapping[str, Any],
) -> Record:
    label = row.record_id
    require(raw.get("schema_version") == "lakehouse.raw-record.v2", f"{label}: schema")
    scalar_state(raw, label)
    require(
        (
            raw.get("global_order"),
            raw.get("record_id"),
            raw.get("experiment"),
            raw.get("cycle"),
            raw.get("position"),
            raw.get("path"),
        )
        == (
            row.global_order,
            row.record_id,
            row.experiment,
            row.cycle,
            row.position,
            row.path,
        ),
        f"{label}: run-sheet identity",
    )
    checks = raw.get("admission_checks")
    require(isinstance(checks, dict) and set(checks) == REQUIRED_RAW_CHECKS, f"{label}: admission keys")
    require(all(value is True for value in checks.values()), f"{label}: admission check")
    for section, keys in {
        "placement": ("client_node", "storage_node", "client_pod_name", "client_pod_uid", "storage_pod_name", "storage_pod_uid"),
        "network": ("client_pod_ip", "storage_pod_ip", "s3_endpoint", "result_return_endpoint", "counter_interface", "counter_ifindex", "host_route_output_interface", "host_master_interface", "host_master_link_speed_bps"),
    }.items():
        require(isinstance(raw.get(section), dict), f"{label}: {section}")
        require(all(raw[section].get(key) == frozen[section].get(key) for key in keys), f"{label}: frozen {section}")
    require(raw["network"].get("service_used") is False, f"{label}: service")
    require(raw["network"].get("snat_observed") is False, f"{label}: snat")
    require(raw["network"].get("dnat_observed") is False, f"{label}: dnat")
    require(raw.get("engine") == frozen.get("engine"), f"{label}: engine")
    require(raw.get("plan") and frozen.get("plan"), f"{label}: plan")
    for key in ("snapshot_id", "schema_id", "partition_spec_id", "planned_files", "projected_columns", "query_parameters", "expected_storage_input_sequence"):
        require(raw["plan"].get(key) == frozen["plan"].get(key), f"{label}: plan {key}")
    expected_ranges = range_sequence(raw["plan"]["expected_storage_input_sequence"], f"{label}: expected ranges")
    operation = raw.get("operation")
    require(isinstance(operation, dict), f"{label}: operation")
    require(operation.get("max_in_flight_depth") == row.max_in_flight_depth, f"{label}: depth")
    for key, value in frozen["operation"].items():
        require(operation.get(key) == value, f"{label}: operation {key}")
    submitted: tuple[tuple[int, str, int, int], ...] | None
    if row.path == PATH_A:
        require("submission_sequence" not in operation, f"{label}: A submission")
        submitted = None
    else:
        submitted = range_sequence(operation.get("submission_sequence"), f"{label}: submitted ranges")
        require(submitted == expected_ranges, f"{label}: submitted range order")
    elapsed, traffic, samples = validate_samples(raw, row)
    canonical = raw["result"].get("canonical_scalar")
    require(isinstance(canonical, dict), f"{label}: canonical scalar")
    signed = integer(canonical.get("signed_scale_4_i64"), f"{label}: signed scalar")
    scale = integer(canonical.get("scale"), f"{label}: scalar scale")
    scalar = (operation.get("result_type"), scale, signed)
    require(scale == 4 and str(signed) == raw["result"].get("canonical_scaled_integer"), f"{label}: scalar representation")
    require(str(signed) == frozen.get("expected_canonical_scaled_integer"), f"{label}: frozen scalar")
    warmup_ref = raw.get("warmup")
    require(isinstance(warmup_ref, dict), f"{label}: warmup reference")
    require(warmup_ref.get("warmup_id") == row.warmup_id, f"{label}: warmup id")
    warmup = reader.confined_json(evidence_root, f"warmup/{row.warmup_id}.json", f"{label}: warmup")
    require(warmup.get("schema_version") == "lakehouse.warmup.v3", f"{label}: warmup schema")
    scalar_state(warmup, f"{label}: warmup")
    require(warmup.get("record_id") == row.record_id and warmup.get("path") == row.path, f"{label}: warmup identity")
    require(warmup.get("plan") and warmup["plan"].get("expected_storage_input_sequence") == frozen["plan"].get("expected_storage_input_sequence"), f"{label}: warmup plan")
    require(warmup.get("engine") == frozen.get("engine"), f"{label}: warmup engine")
    require(warmup.get("canonical_scaled_integer") == frozen.get("expected_canonical_scaled_integer"), f"{label}: warmup scalar")
    require(warmup.get("process_instance_id") == warmup_ref.get("process_instance_id"), f"{label}: warmup process")
    observation = raw.get("observation")
    require(isinstance(observation, dict), f"{label}: observation")
    require(observation.get("process_instance_id") != warmup.get("process_instance_id"), f"{label}: process reuse")
    warmup_completed = integer(warmup.get("completed_monotonic_ns"), f"{label}: warmup completion")
    timed_started = integer(warmup_ref.get("timed_process_started_monotonic_ns"), f"{label}: timed start")
    require(warmup_completed < timed_started <= samples[0].monotonic_ns, f"{label}: warmup ordering")
    counter_ifindex = integer(raw["network"].get("counter_ifindex"), f"{label}: ifindex")
    warmup_flow = reader.confined_json(evidence_root, f"flow/warmup-{row.warmup_id}.json", f"{label}: warmup flow")
    validate_flow(
        warmup_flow,
        f"{label}: warmup flow",
        "warmup",
        row.record_id,
        integer(warmup.get("measurement_start_monotonic_ns"), f"{label}: warmup start"),
        integer(warmup.get("measurement_end_monotonic_ns"), f"{label}: warmup end"),
        counter_ifindex,
        row.path,
        frozen,
    )
    timed_flow = reader.confined_json(evidence_root, f"flow/timed-{row.record_id}.json", f"{label}: timed flow")
    validate_flow(
        timed_flow,
        f"{label}: timed flow",
        "timed",
        row.record_id,
        samples[0].monotonic_ns,
        samples[-1].monotonic_ns,
        counter_ifindex,
        row.path,
        frozen,
    )
    return Record(
        row=row,
        elapsed_ns=elapsed,
        traffic_bytes=traffic,
        samples=samples,
        scalar=scalar,
        expected_ranges=expected_ranges,
        submitted_ranges=submitted,
        operation_without_depth=remove_depth(operation),
        max_in_flight_depth=row.max_in_flight_depth,
        warmup_completed_ns=warmup_completed,
        timed_process_started_ns=timed_started,
        measurement_start_ns=samples[0].monotonic_ns,
        measurement_end_ns=samples[-1].monotonic_ns,
    )


def decimal_fraction(value: Fraction) -> Decimal:
    with localcontext() as context:
        context.prec = 80
        return Decimal(value.numerator) / Decimal(value.denominator)


def estimate(values: Sequence[int]) -> Estimate:
    require(len(values) == 6, "estimate requires six values")
    fractions = [Fraction(value) for value in values]
    mean_fraction = sum(fractions, Fraction()) / 6
    variance = sum((value - mean_fraction) ** 2 for value in fractions) / 5
    with localcontext() as context:
        context.prec = 80
        mean = decimal_fraction(mean_fraction)
        sample_sd = decimal_fraction(variance).sqrt()
        half_width = T_975_DF5 * sample_sd / Decimal(6).sqrt()
        return Estimate(6, +mean, +sample_sd, +(mean - half_width), +(mean + half_width))


def sign_flip(differences: Sequence[int]) -> dict[str, Any]:
    require(len(differences) == 6, "sign flip requires six values")
    observed = sum(differences)
    numerator = 0
    for mask in range(64):
        permuted = sum(
            value if mask & (1 << index) else -value
            for index, value in enumerate(differences)
        )
        numerator += permuted >= observed
    return {
        "alternative": "mean_difference_greater_than_zero",
        "ties_included": True,
        "numerator": numerator,
        "denominator": 64,
        "probability": numerator / 64,
    }


def record_bins(record: Record, bin_count: int) -> list[Fraction]:
    origin = record.samples[0].monotonic_ns
    bins = [Fraction() for _ in range(bin_count)]
    for left, right in zip(record.samples, record.samples[1:]):
        interval_start = left.monotonic_ns - origin
        interval_end = right.monotonic_ns - origin
        duration = interval_end - interval_start
        byte_delta = (right.rx_bytes - left.rx_bytes) + (right.tx_bytes - left.tx_bytes)
        first = interval_start // BIN_NS
        last = (interval_end - 1) // BIN_NS
        for bin_index in range(first, last + 1):
            require(bin_index < bin_count, "trace exceeds fixed extent")
            bin_start = bin_index * BIN_NS
            bin_end = bin_start + BIN_NS
            overlap = min(interval_end, bin_end) - max(interval_start, bin_start)
            bins[bin_index] += Fraction(byte_delta * 8 * overlap, duration * BIN_NS)
    reconstructed = sum(bins, Fraction()) * BIN_NS / 8
    require(reconstructed == record.traffic_bytes, f"{record.row.record_id}: exact trace area")
    return bins


def fraction_text(value: Fraction) -> str:
    return f"{value.numerator}/{value.denominator}"


def fixed_decimal(value: Decimal | Fraction | int, digits: int) -> str:
    decimal = decimal_fraction(value) if isinstance(value, Fraction) else Decimal(value)
    quantum = Decimal(1).scaleb(-digits)
    return format(decimal.quantize(quantum, rounding=ROUND_HALF_EVEN), f".{digits}f")


def percent(value: Fraction) -> str:
    return fixed_decimal(value * 100, 1)


def interval_text(value: Estimate, divisor: int, unit: str, digits: int = 3) -> str:
    divisor_decimal = Decimal(divisor)
    return (
        f"{fixed_decimal(value.mean / divisor_decimal, digits)} {unit} "
        f"[95\\% Student interval {fixed_decimal(value.ci_low / divisor_decimal, digits)}, "
        f"{fixed_decimal(value.ci_high / divisor_decimal, digits)}]"
    )


def exact_probability_text(test: Mapping[str, Any]) -> str:
    return f"{test['numerator']}/{test['denominator']}={Decimal(str(test['probability'])):.4f}"


def analyze_records(records: Sequence[Record], capture_created_at_utc: str, storage_unchanged: bool = True) -> dict[str, Any]:
    if len(records) == 12:
        return analyze_records_r10(records, capture_created_at_utc, storage_unchanged)
    return analyze_records_r09(records, capture_created_at_utc, storage_unchanged)


def analyze_records_r09(records: Sequence[Record], capture_created_at_utc: str, storage_unchanged: bool = True) -> dict[str, Any]:
    require(len(records) == 30, "analysis requires thirty records")
    require([record.row.global_order for record in records] == list(range(1, 31)), "analysis order")
    core_ids = {record.row.record_id for record in records if record.row.experiment == "core"}
    practical_ids = {record.row.record_id for record in records if record.row.experiment == "practical"}
    require(len(core_ids) == 12 and len(practical_ids) == 18 and not core_ids & practical_ids, "disjoint schedules")
    scalar_equal = all(record.scalar == records[0].scalar for record in records)
    require(scalar_equal, "typed scalar equality")
    for left, right in zip(records, records[1:]):
        require(right.warmup_completed_ns > left.measurement_end_ns, "strict record order")
    by_key = {(record.row.experiment, record.row.cycle, record.row.path): record for record in records}
    require(len(by_key) == 30, "duplicate experiment/cycle/path")
    vectors: dict[tuple[str, str], tuple[list[int], list[int]]] = {}
    conditions: list[dict[str, Any]] = []
    estimates: dict[tuple[str, str], tuple[Estimate, Estimate]] = {}
    for experiment, path in CONDITION_ORDER:
        selected = [by_key[(experiment, cycle, path)] for cycle in range(1, 7)]
        traffic = [record.traffic_bytes for record in selected]
        elapsed = [record.elapsed_ns for record in selected]
        traffic_estimate = estimate(traffic)
        elapsed_estimate = estimate(elapsed)
        vectors[(experiment, path)] = (traffic, elapsed)
        estimates[(experiment, path)] = (traffic_estimate, elapsed_estimate)
        conditions.append(
            {
                "experiment": experiment,
                "path": path,
                "traffic_bytes": traffic_estimate.projection(),
                "elapsed_ns": elapsed_estimate.projection(),
            }
        )
    core_b_traffic, core_b_elapsed = vectors[("core", PATH_B)]
    core_c_traffic, core_c_elapsed = vectors[("core", PATH_C)]
    a_traffic, a_elapsed = vectors[("practical", PATH_A)]
    b_traffic, _ = vectors[("practical", PATH_B)]
    c_traffic, c_elapsed = vectors[("practical", PATH_C)]
    contrasts_raw = (
        ("practical-A-minus-B-traffic", "byte", [a - b for a, b in zip(a_traffic, b_traffic)], False),
        ("practical-A-minus-C-traffic", "byte", [a - c for a, c in zip(a_traffic, c_traffic)], True),
        ("practical-A-minus-C-elapsed", "ns", [a - c for a, c in zip(a_elapsed, c_elapsed)], True),
        ("core-B-minus-C-elapsed", "ns", [b - c for b, c in zip(core_b_elapsed, core_c_elapsed)], True),
    )
    contrasts: list[dict[str, Any]] = []
    contrast_estimates: dict[str, Estimate] = {}
    tests: dict[str, dict[str, Any]] = {}
    for name, unit, differences, tested in contrasts_raw:
        current_estimate = estimate(differences)
        contrast_estimates[name] = current_estimate
        test = sign_flip(differences) if tested else None
        if test is not None:
            tests[name] = test
        contrasts.append(
            {
                "name": name,
                "unit": unit,
                "cycle_order": list(range(1, 7)),
                "differences": [str(value) for value in differences],
                "estimate": current_estimate.projection(),
                "exact_one_sided_sign_flip": test,
            }
        )
    core_b = [by_key[("core", cycle, PATH_B)] for cycle in range(1, 7)]
    core_c = [by_key[("core", cycle, PATH_C)] for cycle in range(1, 7)]
    operation_identity = all(
        b.operation_without_depth == c.operation_without_depth
        and b.submitted_ranges == c.submitted_ranges == b.expected_ranges == c.expected_ranges
        and b.max_in_flight_depth == 1
        and c.max_in_flight_depth == 8
        for b, c in zip(core_b, core_c)
    )
    require(operation_identity, "core operation identity")
    sum_core_b_traffic = sum(core_b_traffic)
    sum_core_c_traffic = sum(core_c_traffic)
    require(sum_core_b_traffic > 0 and sum(a_traffic) > 0 and sum(a_elapsed) > 0, "zero denominator")
    core_ratio = Fraction(sum_core_c_traffic, sum_core_b_traffic)
    traffic_guard = core_ratio <= Fraction(101, 100)
    core_probability = tests["core-B-minus-C-elapsed"]
    practical_traffic_probability = tests["practical-A-minus-C-traffic"]
    practical_elapsed_probability = tests["practical-A-minus-C-elapsed"]
    core_gate = core_probability["numerator"] * 20 < core_probability["denominator"]
    practical_traffic_gate = practical_traffic_probability["numerator"] * 40 < practical_traffic_probability["denominator"]
    practical_elapsed_gate = practical_elapsed_probability["numerator"] * 40 < practical_elapsed_probability["denominator"]
    complete_gate = scalar_equal and operation_identity and traffic_guard and core_gate and practical_traffic_gate and practical_elapsed_gate
    reductions = {
        "complete_traffic_fraction": Fraction(sum(a_traffic) - sum(c_traffic), sum(a_traffic)),
        "complete_elapsed_fraction": Fraction(sum(a_elapsed) - sum(c_elapsed), sum(a_elapsed)),
        "serial_offloading_traffic_fraction": Fraction(sum(a_traffic) - sum(b_traffic), sum(a_traffic)),
        "batch_scheduling_elapsed_fraction": Fraction(sum(core_b_elapsed) - sum(core_c_elapsed), sum(core_b_elapsed)),
    }
    practical = [record for record in records if record.row.experiment == "practical"]
    longest = max(record.elapsed_ns for record in practical)
    # The registered plot extends through the next bin edge strictly after the
    # longest practical completion, including an extra zero-rate bin when that
    # completion lies exactly on a 100 ms edge.
    bin_count = longest // BIN_NS + 1
    per_record_bins = {record.row.record_id: record_bins(record, bin_count) for record in practical}
    path_means: dict[str, list[Fraction]] = {}
    for path in (PATH_A, PATH_B, PATH_C):
        selected = [record for record in practical if record.row.path == path]
        require(len(selected) == 6, "practical path count")
        path_means[path] = [
            sum((per_record_bins[record.row.record_id][index] for record in selected), Fraction()) / 6
            for index in range(bin_count)
        ]
    trace_projection = {
        "bin_width_ns": BIN_NS,
        "longest_practical_elapsed_ns": longest,
        "zero_padded_through_ns": bin_count * BIN_NS,
        "paths": {
            path: [
                {
                    "bin_index": index,
                    "start_ns": index * BIN_NS,
                    "end_ns": (index + 1) * BIN_NS,
                    "mean_gbps": float(decimal_fraction(rate)),
                }
                for index, rate in enumerate(path_means[path])
            ]
            for path in (PATH_A, PATH_B, PATH_C)
        },
    }
    analysis_projection = {
        "schema_version": "lakehouse.analysis.v1",
        "source_capture_schema_version": "lakehouse.capture-admission.v1",
        "source_capture_created_at_utc": capture_created_at_utc,
        "source_capture_admitted": True,
        "run_sheet_row_count": 30,
        "records": [
            {
                "global_order": record.row.global_order,
                "record_id": record.row.record_id,
                "experiment": record.row.experiment,
                "cycle": record.row.cycle,
                "position": record.row.position,
                "path": record.row.path,
                "elapsed_ns": record.elapsed_ns,
                "traffic_bytes": record.traffic_bytes,
            }
            for record in records
        ],
        "conditions": conditions,
        "paired_contrasts": contrasts,
        "reductions": {name: float(decimal_fraction(value)) for name, value in reductions.items()},
        "gates": {
            "all_scalars_equal": scalar_equal,
            "bc_operation_identity": operation_identity,
            "core_traffic_ratio_c_over_b": float(decimal_fraction(core_ratio)),
            "core_traffic_guard_at_most_1_01": traffic_guard,
            "core_elapsed_probability_below_0_05": core_gate,
            "practical_traffic_probability_below_0_025": practical_traffic_gate,
            "practical_elapsed_probability_below_0_025": practical_elapsed_gate,
            "complete_acceleration_admitted": complete_gate,
        },
        "practical_bandwidth": trace_projection,
    }
    exact_trace = {
        record_id: [fraction_text(value) for value in values]
        for record_id, values in per_record_bins.items()
    }
    exact_means = {path: [fraction_text(value) for value in values] for path, values in path_means.items()}
    result = {
        "analysis_projection": analysis_projection,
        "exact": {
            "per_record_practical_bandwidth_gbps": exact_trace,
            "practical_mean_bandwidth_gbps": exact_means,
            "core_traffic_ratio_c_over_b": fraction_text(core_ratio),
            "reductions": {name: fraction_text(value) for name, value in reductions.items()},
            "typed_scalar": {
                "logical_type": records[0].scalar[0],
                "scale": records[0].scalar[1],
                "signed_scale_4_i64": records[0].scalar[2],
            },
        },
        "reproduction_items": {
            "01_per_record_traffic": True,
            "02_per_record_elapsed": True,
            "03_fixed_grid_bandwidth": True,
            "04_path_mean_trace_and_completion": True,
            "05_scalar_equality": scalar_equal,
            "06_core_range_and_operation_identity": operation_identity,
            "07_means_and_student_intervals": True,
            "08_probabilities_and_descriptive_interval": True,
            "09_registered_reductions": True,
            "10_five_part_admission": complete_gate,
        },
        "storage_unchanged": storage_unchanged,
        "_calculation": {
            "estimates": estimates,
            "contrast_estimates": contrast_estimates,
            "tests": tests,
            "reductions": reductions,
            "core_ratio": core_ratio,
            "path_means": path_means,
        },
    }
    return result


def analyze_records_r10(
    records: Sequence[Record],
    capture_created_at_utc: str,
    storage_unchanged: bool = True,
) -> dict[str, Any]:
    require(len(records) == 12, "r10 analysis requires twelve records")
    validate_schedule_r10([record.row for record in records])
    scalar_equal = all(record.scalar == records[0].scalar for record in records)
    require(scalar_equal, "r10 typed scalar equality")
    for record in records:
        require(
            record.warmup_completed_ns < record.timed_process_started_ns
            <= record.measurement_start_ns < record.measurement_end_ns,
            "r10 record boundary order",
        )
    for left, right in zip(records, records[1:]):
        require(right.warmup_completed_ns > left.measurement_end_ns, "r10 strict record order")

    by_key = {(record.row.cycle, record.row.path): record for record in records}
    require(len(by_key) == 12, "duplicate r10 cycle/path")
    vectors: dict[str, tuple[list[int], list[int]]] = {}
    estimates: dict[str, tuple[Estimate, Estimate]] = {}
    conditions: list[dict[str, Any]] = []
    for path in (PATH_A, PATH_EDMA):
        selected = [by_key[(cycle, path)] for cycle in range(1, 7)]
        traffic = [record.traffic_bytes for record in selected]
        elapsed = [record.elapsed_ns for record in selected]
        traffic_estimate = estimate(traffic)
        elapsed_estimate = estimate(elapsed)
        vectors[path] = (traffic, elapsed)
        estimates[path] = (traffic_estimate, elapsed_estimate)
        conditions.append(
            {
                # The publication projection retains the practical condition label.
                "experiment": "practical",
                "path": path,
                "traffic_bytes": traffic_estimate.projection(),
                "elapsed_ns": elapsed_estimate.projection(),
            }
        )

    a_traffic, a_elapsed = vectors[PATH_A]
    c_traffic, c_elapsed = vectors[PATH_EDMA]
    contrast_inputs = (
        ("practical-A-minus-C-traffic", "byte", [a - c for a, c in zip(a_traffic, c_traffic)]),
        ("practical-A-minus-C-elapsed", "ns", [a - c for a, c in zip(a_elapsed, c_elapsed)]),
    )
    contrasts: list[dict[str, Any]] = []
    contrast_estimates: dict[str, Estimate] = {}
    tests: dict[str, dict[str, Any]] = {}
    for name, unit, differences in contrast_inputs:
        current_estimate = estimate(differences)
        test = sign_flip(differences)
        contrast_estimates[name] = current_estimate
        tests[name] = test
        contrasts.append(
            {
                "name": name,
                "unit": unit,
                "cycle_order": list(range(1, 7)),
                "differences": [str(value) for value in differences],
                "estimate": current_estimate.projection(),
                "exact_one_sided_sign_flip": test,
            }
        )

    pairs = [
        (by_key[(cycle, PATH_A)], by_key[(cycle, PATH_EDMA)])
        for cycle in range(1, 7)
    ]
    first_expected = pairs[0][0].expected_ranges
    offload_identity = all(
        conventional.max_in_flight_depth is None
        and conventional.submitted_ranges is None
        and offload.max_in_flight_depth == 8
        and conventional.expected_ranges
        == offload.expected_ranges
        == offload.submitted_ranges
        == first_expected
        and operation_without_transport_schedule(conventional.operation_without_depth)
        == operation_without_transport_schedule(offload.operation_without_depth)
        for conventional, offload in pairs
    )
    require(offload_identity, "r10 offload operation identity")
    require(sum(a_traffic) > 0 and sum(a_elapsed) > 0, "r10 zero denominator")
    traffic_gate = tests["practical-A-minus-C-traffic"]["numerator"] * 40 < 64
    elapsed_gate = tests["practical-A-minus-C-elapsed"]["numerator"] * 40 < 64
    complete_gate = scalar_equal and offload_identity and traffic_gate and elapsed_gate
    reductions = {
        "complete_traffic_fraction": Fraction(sum(a_traffic) - sum(c_traffic), sum(a_traffic)),
        "complete_elapsed_fraction": Fraction(sum(a_elapsed) - sum(c_elapsed), sum(a_elapsed)),
    }

    longest = max(record.elapsed_ns for record in records)
    bin_count = longest // BIN_NS + 1
    per_record_bins = {
        record.row.record_id: record_bins(record, bin_count) for record in records
    }
    path_means: dict[str, list[Fraction]] = {}
    for path in (PATH_A, PATH_EDMA):
        selected = [record for record in records if record.row.path == path]
        require(len(selected) == 6, "r10 path count")
        path_means[path] = [
            sum(
                (per_record_bins[record.row.record_id][index] for record in selected),
                Fraction(),
            )
            / 6
            for index in range(bin_count)
        ]
    trace_projection = {
        "bin_width_ns": BIN_NS,
        "longest_practical_elapsed_ns": longest,
        "zero_padded_through_ns": bin_count * BIN_NS,
        "paths": {
            path: [
                {
                    "bin_index": index,
                    "start_ns": index * BIN_NS,
                    "end_ns": (index + 1) * BIN_NS,
                    "mean_gbps": float(decimal_fraction(rate)),
                }
                for index, rate in enumerate(path_means[path])
            ]
            for path in (PATH_A, PATH_EDMA)
        },
    }
    analysis_projection = {
        "schema_version": "lakehouse.analysis.v1",
        "source_capture_schema_version": "lakehouse.capture-admission.v1",
        "source_capture_created_at_utc": capture_created_at_utc,
        "source_capture_admitted": True,
        "run_sheet_row_count": 12,
        "records": [
            {
                "global_order": record.row.global_order,
                "record_id": record.row.record_id,
                "experiment": record.row.experiment,
                "cycle": record.row.cycle,
                "position": record.row.position,
                "path": record.row.path,
                "elapsed_ns": record.elapsed_ns,
                "traffic_bytes": record.traffic_bytes,
            }
            for record in records
        ],
        "conditions": conditions,
        "paired_contrasts": contrasts,
        "reductions": {
            name: float(decimal_fraction(value)) for name, value in reductions.items()
        },
        "gates": {
            "all_scalars_equal": scalar_equal,
            "offload_operation_identity": offload_identity,
            "practical_traffic_probability_below_0_025": traffic_gate,
            "practical_elapsed_probability_below_0_025": elapsed_gate,
            "complete_acceleration_admitted": complete_gate,
        },
        "practical_bandwidth": trace_projection,
    }
    return {
        "analysis_projection": analysis_projection,
        "exact": {
            "per_record_practical_bandwidth_gbps": {
                record_id: [fraction_text(value) for value in values]
                for record_id, values in per_record_bins.items()
            },
            "practical_mean_bandwidth_gbps": {
                path: [fraction_text(value) for value in values]
                for path, values in path_means.items()
            },
            "reductions": {
                name: fraction_text(value) for name, value in reductions.items()
            },
            "typed_scalar": {
                "logical_type": records[0].scalar[0],
                "scale": records[0].scalar[1],
                "signed_scale_4_i64": records[0].scalar[2],
            },
        },
        "reproduction_items": {
            "01_per_record_traffic": True,
            "02_per_record_elapsed": True,
            "03_fixed_grid_bandwidth": True,
            "04_two_path_mean_trace_and_completion": True,
            "05_scalar_equality": scalar_equal,
            "06_offload_operation_identity": offload_identity,
            "07_means_and_student_intervals": True,
            "08_two_exact_sign_flip_probabilities": True,
            "09_registered_reductions": True,
            "10_joint_acceleration_admission": complete_gate,
        },
        "storage_unchanged": storage_unchanged,
        "_calculation": {
            "estimates": estimates,
            "contrast_estimates": contrast_estimates,
            "tests": tests,
            "reductions": reductions,
            "path_means": path_means,
        },
    }


def binding_expectations(result: Mapping[str, Any]) -> dict[str, Any]:
    if result["analysis_projection"]["run_sheet_row_count"] == 12:
        return binding_expectations_r10(result)
    return binding_expectations_r09(result)


def binding_expectations_r09(result: Mapping[str, Any]) -> dict[str, Any]:
    calculation = result["_calculation"]
    estimates = calculation["estimates"]
    contrasts = calculation["contrast_estimates"]
    tests = calculation["tests"]
    reductions = calculation["reductions"]
    trace = result["analysis_projection"]["practical_bandwidth"]
    path_means = calculation["path_means"]
    practical_a = estimates[("practical", PATH_A)]
    practical_b = estimates[("practical", PATH_B)]
    practical_c = estimates[("practical", PATH_C)]
    core_b = estimates[("core", PATH_B)]
    core_c = estimates[("core", PATH_C)]
    max_rate = max(value for values in path_means.values() for value in values)
    with localcontext() as context:
        context.prec = 80
        y_max = (decimal_fraction(max_rate) * Decimal("1.10") * 100).to_integral_value(rounding=ROUND_CEILING) / 100
    exact_values = {
        "BandwidthTimeMax": fixed_decimal(Fraction(trace["zero_padded_through_ns"], NSEC_PER_SECOND), 3),
        "BandwidthYMax": fixed_decimal(y_max, 2),
        "ConventionalMeanCompletion": fixed_decimal(practical_a[1].mean / Decimal(NSEC_PER_SECOND), 3),
        "SerialMeanCompletion": fixed_decimal(practical_b[1].mean / Decimal(NSEC_PER_SECOND), 3),
        "BatchMeanCompletion": fixed_decimal(practical_c[1].mean / Decimal(NSEC_PER_SECOND), 3),
        "ConventionalMeanTraffic": f"{fixed_decimal(practical_a[0].mean / Decimal(BYTES_PER_GIB), 3)}\\,GiB",
        "SerialMeanTraffic": f"{fixed_decimal(practical_b[0].mean / Decimal(BYTES_PER_GIB), 3)}\\,GiB",
        "BatchMeanTraffic": f"{fixed_decimal(practical_c[0].mean / Decimal(BYTES_PER_GIB), 3)}\\,GiB",
        "SerialTrafficDifferenceMeanGiB": fixed_decimal(contrasts["practical-A-minus-B-traffic"].mean / Decimal(BYTES_PER_GIB), 3),
        "CompleteTrafficDifferenceMeanGiB": fixed_decimal(contrasts["practical-A-minus-C-traffic"].mean / Decimal(BYTES_PER_GIB), 3),
        "CompleteElapsedDifferenceMeanSeconds": fixed_decimal(contrasts["practical-A-minus-C-elapsed"].mean / Decimal(NSEC_PER_SECOND), 3),
        "CoreElapsedDifferenceMeanSeconds": fixed_decimal(contrasts["core-B-minus-C-elapsed"].mean / Decimal(NSEC_PER_SECOND), 3),
        "CoreSerialMeanElapsedSeconds": fixed_decimal(core_b[1].mean / Decimal(NSEC_PER_SECOND), 3),
        "CoreBatchMeanElapsedSeconds": fixed_decimal(core_c[1].mean / Decimal(NSEC_PER_SECOND), 3),
    }
    coordinate_names = {
        PATH_A: "ConventionalBandwidthCoordinates",
        PATH_B: "SerialBandwidthCoordinates",
        PATH_C: "BatchBandwidthCoordinates",
    }
    for path, macro in coordinate_names.items():
        points = [
            f"({fixed_decimal(Fraction(index * BIN_NS, NSEC_PER_SECOND), 3)},{fixed_decimal(rate, 2)})"
            for index, rate in enumerate(path_means[path])
        ]
        points.append(f"({exact_values['BandwidthTimeMax']},0.00)")
        exact_values[macro] = " ".join(points)
    formatted = {
        "complete_traffic_percent": percent(reductions["complete_traffic_fraction"]),
        "complete_elapsed_percent": percent(reductions["complete_elapsed_fraction"]),
        "serial_offloading_percent": percent(reductions["serial_offloading_traffic_fraction"]),
        "batch_scheduling_percent": percent(reductions["batch_scheduling_elapsed_fraction"]),
        "practical_a_traffic": fixed_decimal(practical_a[0].mean / Decimal(BYTES_PER_GIB), 3),
        "practical_b_traffic": fixed_decimal(practical_b[0].mean / Decimal(BYTES_PER_GIB), 3),
        "practical_c_traffic": fixed_decimal(practical_c[0].mean / Decimal(BYTES_PER_GIB), 3),
        "practical_a_elapsed": fixed_decimal(practical_a[1].mean / Decimal(NSEC_PER_SECOND), 3),
        "practical_b_elapsed": fixed_decimal(practical_b[1].mean / Decimal(NSEC_PER_SECOND), 3),
        "practical_c_elapsed": fixed_decimal(practical_c[1].mean / Decimal(NSEC_PER_SECOND), 3),
        "ab_traffic_interval": interval_text(contrasts["practical-A-minus-B-traffic"], BYTES_PER_GIB, "GiB"),
        "ac_traffic_interval": interval_text(contrasts["practical-A-minus-C-traffic"], BYTES_PER_GIB, "GiB"),
        "ac_elapsed_interval": interval_text(contrasts["practical-A-minus-C-elapsed"], NSEC_PER_SECOND, "s"),
        "core_elapsed_interval": interval_text(contrasts["core-B-minus-C-elapsed"], NSEC_PER_SECOND, "s"),
        "practical_traffic_probability": exact_probability_text(tests["practical-A-minus-C-traffic"]),
        "practical_elapsed_probability": exact_probability_text(tests["practical-A-minus-C-elapsed"]),
        "core_elapsed_probability": exact_probability_text(tests["core-B-minus-C-elapsed"]),
        "core_traffic_ratio": fixed_decimal(calculation["core_ratio"], 3),
    }
    semantic = {
        "AbstractResultSentence": {
            "required": [
                formatted["complete_traffic_percent"] + "\\%",
                formatted["complete_elapsed_percent"] + "\\%",
                "storage-node",
            ],
            "forbidden_regex": r"(?i)\b(p-value|probability|confidence|interval|significance|statistical)\b",
            "sentence_count": 1,
        },
        "FigureResultCaption": {
            "required": [formatted[key] for key in (
                "practical_a_traffic", "practical_b_traffic", "practical_c_traffic",
                "practical_a_elapsed", "practical_b_elapsed", "practical_c_elapsed",
            )],
        },
        "PracticalResultRows": {
            "row_count": 5,
            "required": [
                formatted["ab_traffic_interval"],
                formatted["ac_traffic_interval"],
                formatted["ac_elapsed_interval"],
                formatted["practical_traffic_probability"],
                formatted["practical_elapsed_probability"],
                "identical scalar",
            ],
        },
        "CoreContrastRow": {
            "row_count": 1,
            "required": [
                formatted["core_elapsed_interval"],
                formatted["core_elapsed_probability"],
                formatted["core_traffic_ratio"],
                "identical scalar",
            ],
        },
        "NetworkResultParagraph": {
            "sentence_range": [5, 7],
            "required": [formatted[key] for key in (
                "practical_a_traffic", "practical_b_traffic", "practical_c_traffic",
                "practical_a_elapsed", "practical_b_elapsed", "practical_c_elapsed",
                "complete_traffic_percent", "complete_elapsed_percent",
                "batch_scheduling_percent", "core_elapsed_probability", "core_traffic_ratio",
            )] + ["storage-node"],
        },
        "StorageResultSentence": {
            "sentence_count": 1,
            "required": ["physical storage", "unchanged", "thirty"],
        },
        "DiscussionResultParagraph": {
            "sentence_range": [5, 7],
            "required": [formatted[key] for key in (
                "complete_traffic_percent", "complete_elapsed_percent",
                "serial_offloading_percent", "batch_scheduling_percent", "core_elapsed_probability",
            )] + ["storage-node"],
        },
        "ConclusionResultSentence": {
            "sentence_count": 1,
            "required": [formatted["complete_traffic_percent"] + "\\%", formatted["complete_elapsed_percent"] + "\\%"],
        },
    }
    return {
        "schema_version": "lakehouse.second-analyst-bindings.v1",
        "required_bindings": list(REQUIRED_BINDINGS),
        "auxiliary_bindings": list(AUXILIARY_BINDINGS),
        "exact_values": exact_values,
        "semantic_values": formatted,
        "semantic_contracts": semantic,
    }


def binding_expectations_r10(result: Mapping[str, Any]) -> dict[str, Any]:
    calculation = result["_calculation"]
    estimates = calculation["estimates"]
    contrasts = calculation["contrast_estimates"]
    tests = calculation["tests"]
    reductions = calculation["reductions"]
    path_means = calculation["path_means"]
    trace = result["analysis_projection"]["practical_bandwidth"]
    conventional = estimates[PATH_A]
    offload = estimates[PATH_EDMA]
    max_rate = max(value for values in path_means.values() for value in values)
    with localcontext() as context:
        context.prec = 80
        y_max = (
            decimal_fraction(max_rate) * Decimal("1.10") * 100
        ).to_integral_value(rounding=ROUND_CEILING) / 100
    exact_values = {
        "BandwidthTimeMax": fixed_decimal(
            Fraction(trace["zero_padded_through_ns"], NSEC_PER_SECOND), 3
        ),
        "BandwidthYMax": fixed_decimal(y_max, 2),
        "ConventionalMeanCompletion": fixed_decimal(
            conventional[1].mean / Decimal(NSEC_PER_SECOND), 3
        ),
        "OffloadMeanCompletion": fixed_decimal(
            offload[1].mean / Decimal(NSEC_PER_SECOND), 3
        ),
        "ConventionalMeanTraffic": (
            f"{fixed_decimal(conventional[0].mean / Decimal(BYTES_PER_GIB), 3)}\\,GiB"
        ),
        "OffloadMeanTraffic": (
            f"{fixed_decimal(offload[0].mean / Decimal(BYTES_PER_KIB), 1)}\\,KiB"
        ),
    }
    for path, macro in (
        (PATH_A, "ConventionalBandwidthCoordinates"),
        (PATH_EDMA, "OffloadBandwidthCoordinates"),
    ):
        digits = 6 if path == PATH_EDMA else 2
        points = [
            f"({fixed_decimal(Fraction(index * BIN_NS, NSEC_PER_SECOND), 3)},{fixed_decimal(rate, digits)})"
            for index, rate in enumerate(path_means[path])
        ]
        points.append(
            f"({exact_values['BandwidthTimeMax']},{fixed_decimal(0, digits)})"
        )
        exact_values[macro] = " ".join(points)

    formatted = {
        "traffic_reduction": fixed_decimal(
            reductions["complete_traffic_fraction"] * 100, 3
        ),
        "elapsed_reduction": percent(reductions["complete_elapsed_fraction"]),
        "a_traffic": fixed_decimal(
            conventional[0].mean / Decimal(BYTES_PER_GIB), 3
        ),
        "c_traffic": fixed_decimal(offload[0].mean / Decimal(BYTES_PER_KIB), 1),
        "a_elapsed": fixed_decimal(
            conventional[1].mean / Decimal(NSEC_PER_SECOND), 3
        ),
        "c_elapsed": fixed_decimal(offload[1].mean / Decimal(NSEC_PER_SECOND), 3),
        "a_traffic_interval": interval_text(conventional[0], BYTES_PER_GIB, "GiB"),
        "c_traffic_interval": interval_text(offload[0], BYTES_PER_KIB, "KiB", 1),
        "a_elapsed_interval": interval_text(conventional[1], NSEC_PER_SECOND, "s"),
        "c_elapsed_interval": interval_text(offload[1], NSEC_PER_SECOND, "s"),
        "traffic_interval": interval_text(
            contrasts["practical-A-minus-C-traffic"], BYTES_PER_GIB, "GiB"
        ),
        "elapsed_interval": interval_text(
            contrasts["practical-A-minus-C-elapsed"], NSEC_PER_SECOND, "s"
        ),
        "traffic_probability": exact_probability_text(
            tests["practical-A-minus-C-traffic"]
        ),
        "elapsed_probability": exact_probability_text(
            tests["practical-A-minus-C-elapsed"]
        ),
    }
    semantic = {
        "AbstractResultSentence": {
            "required": [
                formatted["traffic_reduction"] + "\\%",
                formatted["elapsed_reduction"] + "\\%",
            ],
            "forbidden_regex": r"(?i)\b(p-value|probability|confidence|interval|significance|statistical)\b",
            "sentence_count": 1,
        },
        "FigureResultCaption": {
            "required": [formatted[key] for key in (
                "a_traffic", "c_traffic", "a_elapsed", "c_elapsed"
            )],
            "sentence_count": 1,
        },
        "PracticalResultRows": {
            "row_count": 3,
            "required": [formatted[key] for key in (
                "a_traffic_interval", "c_traffic_interval",
                "a_elapsed_interval", "c_elapsed_interval",
                "traffic_interval", "elapsed_interval",
                "traffic_probability", "elapsed_probability",
            )] + ["identical scalar"],
        },
        "NetworkResultParagraph": {
            "sentence_count": 5,
            "required": [formatted[key] for key in (
                "a_traffic", "c_traffic", "a_elapsed", "c_elapsed",
                "traffic_reduction", "elapsed_reduction",
                "traffic_probability", "elapsed_probability",
            )] + ["network acceleration"],
        },
        "StorageResultSentence": {
            "sentence_count": 1,
            "required": [
                formatted["traffic_reduction"],
                formatted["elapsed_reduction"],
                "Ops-provisioned",
                "storage path",
            ],
        },
        "DiscussionResultParagraph": {
            "sentence_count": 5,
            "required": [
                formatted["traffic_reduction"],
                formatted["elapsed_reduction"],
                "Result Return",
                "Parquet",
                "bandwidth",
            ],
        },
        "ConclusionResultSentence": {
            "sentence_count": 1,
            "required": [
                formatted["traffic_reduction"] + "\\%",
                formatted["elapsed_reduction"] + "\\%",
            ],
        },
    }
    return {
        "schema_version": "lakehouse.second-analyst-bindings.v1",
        "required_bindings": list(R10_REQUIRED_BINDINGS),
        "auxiliary_bindings": list(R10_AUXILIARY_BINDINGS),
        "exact_values": exact_values,
        "semantic_values": formatted,
        "semantic_contracts": semantic,
    }


def bandwidth_csv_bytes(result: Mapping[str, Any]) -> bytes:
    from io import StringIO

    trace = result["analysis_projection"]["practical_bandwidth"]
    paths = trace["paths"]
    stream = StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    r10 = result["analysis_projection"]["run_sheet_row_count"] == 12
    paths_in_order = (PATH_A, PATH_EDMA) if r10 else (PATH_A, PATH_B, PATH_C)
    headers = (
        "A_compute_pulls_data_mean_gbps",
        "C_wasm_edma_mean_gbps",
    ) if r10 else (
        "A_compute_pulls_data_mean_gbps",
        "B_wasm_serial_mean_gbps",
        "C_wasm_batch_mean_gbps",
    )
    writer.writerow(
        ("bin_index", "bin_start_seconds", "bin_end_seconds", *headers)
    )
    for index in range(len(paths[PATH_A])):
        writer.writerow(
            (
                index,
                paths[PATH_A][index]["start_ns"] / NSEC_PER_SECOND,
                paths[PATH_A][index]["end_ns"] / NSEC_PER_SECOND,
                *(paths[path][index]["mean_gbps"] for path in paths_in_order),
            )
        )
    return stream.getvalue().encode("utf-8")


def validate_capture_and_load(args: argparse.Namespace, reader: InputReader) -> tuple[list[Record], dict[str, Any], dict[str, Any]]:
    for path, label in (
        (args.schema, "field dictionary"),
        (args.contract, "raw contract"),
        (args.registration, "pre-registration"),
        (args.binding_schema, "binding schema"),
    ):
        reader.bytes(path, label)
    rows = read_run_sheet(reader, args.run_sheet)
    root = args.evidence_root
    require(root.is_dir() and not root.is_symlink(), "evidence root")
    require(args.ledger_root.is_dir() and not args.ledger_root.is_symlink(), "ledger root")
    capture = reader.json(root / "CAPTURE-ADMISSION.json", "capture admission")
    require(capture.get("schema_version") == "lakehouse.capture-admission.v1", "capture schema")
    scalar_state(capture, "capture admission")
    capture_checks = capture.get("admission_checks")
    required_capture_checks = (
        R10_REQUIRED_CAPTURE_CHECKS if len(rows) == 12 else R09_REQUIRED_CAPTURE_CHECKS
    )
    require(isinstance(capture_checks, dict) and set(capture_checks) == required_capture_checks, "capture admission keys")
    require(all(value is True for value in capture_checks.values()), "capture admission check")
    require(capture.get("run_sheet_row_count") == len(rows), "capture row count")
    require(capture.get("record_ids") == [row.record_id for row in rows], "capture record IDs")
    frozen_bytes = reader.bytes(root / "FROZEN-CONFIG.json", "frozen config")
    frozen = json.loads(frozen_bytes, object_pairs_hook=strict_object)
    require(frozen.get("schema_version") == "lakehouse.evidence-config.v1", "frozen schema")
    scalar_state(frozen, "frozen config")
    frozen_ref = capture.get("frozen_config")
    require(isinstance(frozen_ref, dict), "capture frozen reference")
    require(frozen_ref.get("file") == "FROZEN-CONFIG.json", "frozen filename")
    require(frozen_ref.get("sha256") == sha256(frozen_bytes), "frozen digest")
    require(frozen_ref.get("published_monotonic_ns") == frozen.get("published_monotonic_ns"), "frozen publication")
    exact_json_names(root / "raw", {f"{row.record_id}.json" for row in rows}, "raw")
    exact_json_names(root / "warmup", {f"{row.warmup_id}.json" for row in rows}, "warmup")
    exact_json_names(
        root / "flow",
        {f"warmup-{row.warmup_id}.json" for row in rows}
        | {f"timed-{row.record_id}.json" for row in rows},
        "flow",
    )
    capture_records = capture.get("records")
    require(isinstance(capture_records, list) and len(capture_records) == len(rows), "capture records")
    for row, entry in zip(rows, capture_records):
        require(
            entry == {
                "global_order": row.global_order,
                "record_id": row.record_id,
                "raw_file": f"raw/{row.record_id}.json",
                "complete": True,
                "admitted": True,
            },
            f"capture record entry {row.record_id}",
        )
    records = [
        validate_record(
            reader,
            root,
            row,
            reader.json(root / "raw" / f"{row.record_id}.json", f"raw {row.record_id}"),
            frozen,
        )
        for row in rows
    ]
    rounds = capture.get("capture_rounds")
    measurement_invocations = measurement_invocation_round_ids(rounds)
    exact_json_names(
        root / "rounds",
        {f"{round_id}.json" for round_id in measurement_invocations},
        "rounds",
    )
    measurement_rounds = set()
    previous_ledger_end_utc: tuple[datetime, Fraction] | None = None
    previous_ledger_end_monotonic: Decimal | None = None
    for entry in rounds:
        round_id = entry.get("round_id")
        phase = entry.get("phase")
        require(entry.get("coding_charge_within_3600_seconds") is True, "round coding gate")
        require(0 <= finite_number(entry.get("coding_charge_seconds"), "coding charge") <= 3600, "coding charge")
        require(finite_number(entry.get("exempt_experiment_runtime_seconds"), "experiment runtime") >= 0, "experiment runtime")
        if entry.get("background_handoff") is True:
            require(entry.get("result_access_deferred") is True, "background result deferral")
        ledger_relative = entry.get("ledger_path")
        require(isinstance(ledger_relative, str), f"ledger {round_id}: path")
        ledger_bytes = reader.confined_bytes(
            args.ledger_root, ledger_relative, f"ledger {round_id}"
        )
        try:
            ledger_source = ledger_bytes.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ReproductionError(
                f"ledger {round_id}: invalid UTF-8: {error}"
            ) from error
        parsed_ledger = validate_capture_ledger_entry(
            entry,
            ledger_source,
            previous_ledger_end_utc,
            previous_ledger_end_monotonic,
        )
        previous_ledger_end_utc = parsed_ledger.end_utc_order
        previous_ledger_end_monotonic = parsed_ledger.end_monotonic_seconds
        if phase == "measurement":
            invocation = reader.json(
                root / "rounds" / f"{round_id}.json", f"round {round_id}"
            )
            require(
                invocation.get("schema_version") == "lakehouse.invocation-round.v1",
                "invocation schema",
            )
            scalar_state(invocation, f"round {round_id}")
            require(
                invocation.get("round_id") == round_id
                and invocation.get("ledger_path") == entry.get("ledger_path"),
                "round identity",
            )
            measurement_rounds.add(round_id)
    require(measurement_rounds == measurement_invocations, "measurement invocation coverage")
    raw_rounds = {record.get("round", {}).get("round_id") for record in [reader.json(root / "raw" / f"{row.record_id}.json", f"raw round {row.record_id}") for row in rows]}
    require(raw_rounds == measurement_rounds, "measurement round coverage")
    last_end = records[-1].measurement_end_ns
    resource_relative = capture.get("resource_isolation", {}).get("final_evidence_file")
    environment_relative = capture.get("environment", {}).get("final_evidence_file")
    opening_relative = capture.get("opening_gate", {}).get("final_evidence_file")
    resource = reader.confined_json(root, resource_relative, "final resource")
    environment = reader.confined_json(root, environment_relative, "final environment")
    opening = reader.confined_json(root, opening_relative, "opening gate")
    for document, schema, label in (
        (resource, "lakehouse.resource-final.v1", "final resource"),
        (environment, "lakehouse.environment-final.v1", "final environment"),
        (opening, "lakehouse.opening-gate.v1", "opening gate"),
    ):
        require(document.get("schema_version") == schema, f"{label}: schema")
        scalar_state(document, label)
    require(resource.get("observed_monotonic_ns", 0) > last_end, "resource final time")
    require(environment.get("observed_monotonic_ns", 0) > last_end, "environment final time")
    for key in ("storage_unchanged_during_capture", "no_restart", "no_migration", "no_remount", "only_storage_pod_mounted_pvc", "client_had_no_volume_mount"):
        require(resource.get(key) is True, f"resource final: {key}")
    require(environment.get("identities") == frozen.get("environment", {}).get("identities"), "environment final identities")
    require(environment.get("remained_fixed") is True, "environment final fixed")
    require(opening.get("observed_monotonic_ns") <= frozen.get("published_monotonic_ns"), "opening time")
    return records, capture, frozen


def serializable_result(result: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in result.items() if key != "_calculation"}


def publish_directory(output_dir: Path, artifacts: Mapping[str, bytes]) -> None:
    require(not output_dir.exists(), f"output exists: {output_dir}")
    parent = output_dir.parent
    require(parent.is_dir(), "output parent does not exist")
    partial = parent / f".{output_dir.name}.partial"
    require(not partial.exists(), f"partial output exists: {partial}")
    partial.mkdir(mode=0o700)
    try:
        for name, data in artifacts.items():
            path = partial / name
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            descriptor = os.open(path, flags, 0o600)
            try:
                with os.fdopen(descriptor, "wb", closefd=False) as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                os.close(descriptor)
        directory_descriptor = os.open(partial, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
        partial.rename(output_dir)
        parent_descriptor = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(parent_descriptor)
        finally:
            os.close(parent_descriptor)
    except Exception:
        for path in partial.iterdir() if partial.exists() else ():
            path.unlink()
        if partial.exists():
            partial.rmdir()
        raise


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-sheet", type=Path, required=True)
    parser.add_argument("--schema", type=Path, required=True)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--registration", type=Path, required=True)
    parser.add_argument("--binding-schema", type=Path, required=True)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--ledger-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    reader = InputReader()
    records, capture, _frozen = validate_capture_and_load(args, reader)
    result = analyze_records(records, str(capture.get("created_at_utc")))
    require(
        len(result["reproduction_items"]) == 10
        and all(result["reproduction_items"].values()),
        "registered acceleration gate rejects capture",
    )
    bindings = binding_expectations(result)
    source_path = Path(__file__)
    source_identity = {"path": str(source_path.resolve()), "sha256": sha256(source_path.read_bytes())}
    manifest = {
        "schema_version": "lakehouse.second-analyst-input-manifest.v1",
        "implementation": source_identity,
        "inputs": dict(sorted(reader.manifest.items())),
    }
    manifest_bytes = json_bytes(manifest)
    output = serializable_result(result)
    output.update(
        {
            "schema_version": "lakehouse.second-analyst.v1",
            "complete": True,
            "admitted": True,
            "discrepancies": [],
            "implementation_sha256": source_identity["sha256"],
            "input_manifest_sha256": sha256(manifest_bytes),
        }
    )
    publish_directory(
        args.output_dir,
        {
            "INPUT-MANIFEST.json": manifest_bytes,
            "SECOND-ANALYST.json": json_bytes(output),
            "SECOND-ANALYST-BANDWIDTH.csv": bandwidth_csv_bytes(result),
            "SECOND-ANALYST-BINDINGS.json": json_bytes(bindings),
        },
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ReproductionError as error:
        print(f"independent reproduction rejected: {error}", file=sys.stderr)
        raise SystemExit(1)
