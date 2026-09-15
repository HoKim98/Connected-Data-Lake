#!/usr/bin/env python3
"""Fail-closed comparison of independent and primary LAKEHOUSE artifacts.

The comparison phase is deliberately separate from reproduction.  Only this
program accepts primary-analysis artifacts; reproduce.py does not read them.
No TeX binding is emitted by this program.  A discrepancy produces a rejected
JSON decision and a human-readable rejection report.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import sys
from io import StringIO
from pathlib import Path
from typing import Any, Mapping, Sequence

from reproduce import (
    R09_AUXILIARY_BINDINGS,
    R09_REQUIRED_BINDINGS,
    R10_AUXILIARY_BINDINGS,
    R10_REQUIRED_BINDINGS,
    ReproductionError,
    json_bytes,
    publish_directory,
    sha256,
    strict_object,
)


MAX_REPORTED_DISCREPANCIES = 200
R09_EXPECTED_CSV_HEADER = (
    "bin_index",
    "bin_start_seconds",
    "bin_end_seconds",
    "A_compute_pulls_data_mean_gbps",
    "B_wasm_serial_mean_gbps",
    "C_wasm_batch_mean_gbps",
)
R10_EXPECTED_CSV_HEADER = (
    "bin_index",
    "bin_start_seconds",
    "bin_end_seconds",
    "A_compute_pulls_data_mean_gbps",
    "C_wasm_edma_mean_gbps",
)
EXPECTED_CSV_HEADER = R09_EXPECTED_CSV_HEADER
DEFENSIVE_LANGUAGE = re.compile(
    r"(?i)\b(?:limitation|limitations|caveat|caveats|"
    r"threats?\s+to\s+validity|however|nevertheless|nonetheless|future\s+work)\b"
)


class ComparisonError(RuntimeError):
    """A malformed comparison input or an unsafe output request."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ComparisonError(message)


def regular_bytes(path: Path, label: str) -> bytes:
    require(path.is_file() and not path.is_symlink(), f"{label}: not a regular file")
    data = path.read_bytes()
    require(bool(data), f"{label}: empty")
    return data


def strict_json(data: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            data,
            object_pairs_hook=strict_object,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ComparisonError(f"{label}: invalid number {token}")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ReproductionError) as error:
        raise ComparisonError(f"{label}: invalid JSON: {error}") from error
    require(isinstance(value, dict), f"{label}: root is not an object")
    return value


def add_discrepancy(discrepancies: list[str], message: str) -> None:
    if len(discrepancies) < MAX_REPORTED_DISCREPANCIES:
        discrepancies.append(message)
    elif len(discrepancies) == MAX_REPORTED_DISCREPANCIES:
        discrepancies.append("additional discrepancies omitted")


def numeric_tolerance(left: float, right: float) -> float:
    return max(
        8.0 * math.ulp(left),
        8.0 * math.ulp(right),
        1.0e-12 * max(1.0, abs(left), abs(right)),
    )


def compare_values(
    independent: Any,
    primary: Any,
    path: str,
    discrepancies: list[str],
) -> None:
    """Recursively compare a complete JSON projection with narrow float tolerance."""

    if isinstance(independent, bool) or isinstance(primary, bool):
        if type(independent) is not type(primary) or independent != primary:
            add_discrepancy(discrepancies, f"{path}: {independent!r} != {primary!r}")
        return
    if isinstance(independent, (int, float)) and isinstance(primary, (int, float)):
        if isinstance(independent, int) and isinstance(primary, int):
            if independent != primary:
                add_discrepancy(discrepancies, f"{path}: {independent} != {primary}")
            return
        left = float(independent)
        right = float(primary)
        if not (math.isfinite(left) and math.isfinite(right)):
            add_discrepancy(discrepancies, f"{path}: non-finite number")
            return
        tolerance = numeric_tolerance(left, right)
        if abs(left - right) > tolerance:
            add_discrepancy(
                discrepancies,
                f"{path}: {left:.17g} != {right:.17g} (tolerance {tolerance:.3g})",
            )
        return
    if isinstance(independent, Mapping) and isinstance(primary, Mapping):
        left_keys = set(independent)
        right_keys = set(primary)
        for key in sorted(left_keys - right_keys):
            add_discrepancy(discrepancies, f"{path}: primary missing key {key!r}")
        for key in sorted(right_keys - left_keys):
            add_discrepancy(discrepancies, f"{path}: unexpected primary key {key!r}")
        for key in sorted(left_keys & right_keys):
            compare_values(
                independent[key],
                primary[key],
                f"{path}.{key}",
                discrepancies,
            )
        return
    if isinstance(independent, list) and isinstance(primary, list):
        if len(independent) != len(primary):
            add_discrepancy(
                discrepancies,
                f"{path}: list lengths {len(independent)} != {len(primary)}",
            )
        for index, (left, right) in enumerate(zip(independent, primary)):
            compare_values(left, right, f"{path}[{index}]", discrepancies)
        return
    if type(independent) is not type(primary) or independent != primary:
        add_discrepancy(discrepancies, f"{path}: {independent!r} != {primary!r}")


def compare_csv(
    independent_bytes: bytes,
    primary_bytes: bytes,
    discrepancies: list[str],
    expected_header: tuple[str, ...] = EXPECTED_CSV_HEADER,
) -> None:
    try:
        independent_rows = list(csv.DictReader(StringIO(independent_bytes.decode("utf-8"))))
        primary_rows = list(csv.DictReader(StringIO(primary_bytes.decode("utf-8"))))
    except UnicodeDecodeError as error:
        raise ComparisonError(f"bandwidth CSV is not UTF-8: {error}") from error
    independent_header = tuple(independent_rows[0].keys()) if independent_rows else ()
    primary_header = tuple(primary_rows[0].keys()) if primary_rows else ()
    if independent_header != expected_header:
        add_discrepancy(discrepancies, "independent bandwidth CSV header differs")
    if primary_header != expected_header:
        add_discrepancy(discrepancies, "primary bandwidth CSV header differs")
    if len(independent_rows) != len(primary_rows):
        add_discrepancy(
            discrepancies,
            f"bandwidth CSV row count: {len(independent_rows)} != {len(primary_rows)}",
        )
    for row_index, (left, right) in enumerate(zip(independent_rows, primary_rows), 1):
        for column in expected_header:
            left_text = left.get(column)
            right_text = right.get(column)
            if left_text is None or right_text is None:
                add_discrepancy(
                    discrepancies,
                    f"bandwidth CSV row {row_index}: missing {column}",
                )
                continue
            if column == "bin_index":
                try:
                    equal = int(left_text) == int(right_text)
                except ValueError:
                    equal = False
                if not equal:
                    add_discrepancy(
                        discrepancies,
                        f"bandwidth CSV row {row_index} {column}: {left_text!r} != {right_text!r}",
                    )
                continue
            try:
                left_value = float(left_text)
                right_value = float(right_text)
            except ValueError:
                add_discrepancy(
                    discrepancies,
                    f"bandwidth CSV row {row_index} {column}: non-numeric value",
                )
                continue
            if not (math.isfinite(left_value) and math.isfinite(right_value)):
                add_discrepancy(
                    discrepancies,
                    f"bandwidth CSV row {row_index} {column}: non-finite value",
                )
                continue
            tolerance = numeric_tolerance(left_value, right_value)
            if abs(left_value - right_value) > tolerance:
                add_discrepancy(
                    discrepancies,
                    f"bandwidth CSV row {row_index} {column}: values differ",
                )


def braced_value(source: str, start: int, label: str) -> tuple[str, int]:
    require(start < len(source) and source[start] == "{", f"{label}: expected '{{'")
    depth = 1
    index = start + 1
    value_start = index
    while index < len(source):
        character = source[index]
        if character == "\\" and index + 1 < len(source):
            index += 2
            continue
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return source[value_start:index], index + 1
        index += 1
    raise ComparisonError(f"{label}: unbalanced braces")


def skip_space(source: str, index: int) -> int:
    while index < len(source) and source[index].isspace():
        index += 1
    return index


def parse_tex_macros(source: str) -> tuple[dict[str, str], dict[str, int]]:
    """Parse zero-argument command definitions while preserving nested bodies."""

    values: dict[str, str] = {}
    counts: dict[str, int] = {}

    command_pattern = re.compile(r"\\(?:newcommand|renewcommand|providecommand)\*?")
    for match in command_pattern.finditer(source):
        index = skip_space(source, match.end())
        name_body, index = braced_value(source, index, "command name")
        require(re.fullmatch(r"\\[A-Za-z@]+", name_body) is not None, "invalid command name")
        name = name_body[1:]
        index = skip_space(source, index)
        require(index >= len(source) or source[index] != "[", f"{name}: arguments forbidden")
        body, _ = braced_value(source, index, name)
        counts[name] = counts.get(name, 0) + 1
        values.setdefault(name, body)

    definition_pattern = re.compile(r"\\def\s*\\([A-Za-z@]+)")
    for match in definition_pattern.finditer(source):
        name = match.group(1)
        index = skip_space(source, match.end())
        require(index >= len(source) or source[index] != "#", f"{name}: arguments forbidden")
        body, _ = braced_value(source, index, name)
        counts[name] = counts.get(name, 0) + 1
        values.setdefault(name, body)
    return values, counts


def sentence_count(value: str) -> int:
    normalized = re.sub(r"\\(?:emph|textbf|textit|mbox)\s*\{", "", value)
    return len(re.findall(r"[.!?](?=\s|$)", normalized))


def table_row_count(value: str) -> int:
    return len(re.findall(r"(?<!\\)\\\\(?!\\)", value))


def validate_bindings(
    tex_source: str,
    expectations: Mapping[str, Any],
    discrepancies: list[str],
    run_sheet_row_count: int,
) -> None:
    values, counts = parse_tex_macros(tex_source)
    registered_required = expectations.get("required_bindings")
    registered_auxiliary = expectations.get("auxiliary_bindings")
    require(
        isinstance(registered_required, list)
        and all(isinstance(name, str) and name for name in registered_required),
        "binding expectations: required registry",
    )
    require(
        isinstance(registered_auxiliary, list)
        and all(isinstance(name, str) and name for name in registered_auxiliary),
        "binding expectations: auxiliary registry",
    )
    registry = (
        tuple(registered_required),
        tuple(registered_auxiliary),
    )
    if run_sheet_row_count == 12:
        expected_registry = (
            tuple(R10_REQUIRED_BINDINGS),
            tuple(R10_AUXILIARY_BINDINGS),
        )
    elif run_sheet_row_count == 30:
        expected_registry = (
            tuple(R09_REQUIRED_BINDINGS),
            tuple(R09_AUXILIARY_BINDINGS),
        )
    else:
        raise ComparisonError("binding validation: unknown analysis design")
    if registry != expected_registry:
        add_discrepancy(
            discrepancies,
            f"independent binding registry differs for {run_sheet_row_count}-row design",
        )
    required_bindings, auxiliary_bindings = expected_registry
    expected_names = set(required_bindings) | set(auxiliary_bindings) | {
        "MeasuredResultBindings"
    }
    for name in sorted(expected_names):
        if counts.get(name) != 1:
            add_discrepancy(
                discrepancies,
                f"binding {name}: definition count is {counts.get(name, 0)}, expected 1",
            )
    for name in sorted(set(counts) - expected_names):
        add_discrepancy(discrepancies, f"unexpected result binding {name}")
    if values.get("MeasuredResultBindings") != "1":
        add_discrepancy(discrepancies, "MeasuredResultBindings is not exactly 1")
    exact_values = expectations.get("exact_values")
    semantic_contracts = expectations.get("semantic_contracts")
    if expectations.get("schema_version") != "lakehouse.second-analyst-bindings.v1":
        add_discrepancy(discrepancies, "independent binding-expectation schema differs")
    require(isinstance(exact_values, dict), "binding expectations: exact values")
    require(isinstance(semantic_contracts, dict), "binding expectations: semantic contracts")
    expected_value_names = set(required_bindings) | set(auxiliary_bindings)
    if set(exact_values) & set(semantic_contracts):
        add_discrepancy(discrepancies, "independent binding expectations overlap")
    if set(exact_values) | set(semantic_contracts) != expected_value_names:
        add_discrepancy(discrepancies, "independent binding expectation set differs")
    for name, expected in exact_values.items():
        if values.get(name, "").strip() != expected:
            add_discrepancy(discrepancies, f"binding {name}: exact value differs")
    for name, contract in semantic_contracts.items():
        require(isinstance(contract, dict), f"binding {name}: malformed semantic contract")
        value = values.get(name, "")
        if not value.strip():
            add_discrepancy(discrepancies, f"binding {name}: empty")
            continue
        for required in contract.get("required", []):
            if required not in value:
                add_discrepancy(
                    discrepancies,
                    f"binding {name}: missing registered value {required!r}",
                )
        forbidden = contract.get("forbidden_regex")
        if forbidden and re.search(forbidden, value):
            add_discrepancy(discrepancies, f"binding {name}: forbidden statistical language")
        if DEFENSIVE_LANGUAGE.search(value):
            add_discrepancy(discrepancies, f"binding {name}: defensive or limitation language")
        if "row_count" in contract:
            observed_rows = table_row_count(value)
            if observed_rows != contract["row_count"]:
                add_discrepancy(
                    discrepancies,
                    f"binding {name}: row count {observed_rows} != {contract['row_count']}",
                )
        observed_sentences = sentence_count(value)
        if "sentence_count" in contract and observed_sentences != contract["sentence_count"]:
            add_discrepancy(
                discrepancies,
                f"binding {name}: sentence count {observed_sentences} != {contract['sentence_count']}",
            )
        if "sentence_range" in contract:
            lower, upper = contract["sentence_range"]
            if not lower <= observed_sentences <= upper:
                add_discrepancy(
                    discrepancies,
                    f"binding {name}: sentence count {observed_sentences} outside {lower}--{upper}",
                )


def input_identity(path: Path, data: bytes) -> dict[str, Any]:
    return {
        "path": str(path.resolve()),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
    }


def comparison_report(decision: Mapping[str, Any]) -> bytes:
    admitted = decision["admitted"]
    lines = [
        "# Second-analyst comparison",
        "",
        f"Status: **{'ADMITTED' if admitted else 'REJECTED'}**",
        "",
        "The decision compares the independently reconstructed analysis, bandwidth trace, and result bindings against the primary artifacts.",
        "",
        f"Discrepancies: {len(decision['discrepancies'])}",
    ]
    if decision["discrepancies"]:
        lines.extend(("", "## Discrepancies", ""))
        lines.extend(f"- {item}" for item in decision["discrepancies"])
    lines.append("")
    return ("\n".join(lines)).encode("utf-8")


def compare_artifacts(
    independent_dir: Path,
    primary_analysis_path: Path,
    primary_bandwidth_path: Path,
    primary_bindings_path: Path,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    expected_independent_names = {
        "INPUT-MANIFEST.json",
        "SECOND-ANALYST.json",
        "SECOND-ANALYST-BANDWIDTH.csv",
        "SECOND-ANALYST-BINDINGS.json",
    }
    require(independent_dir.is_dir() and not independent_dir.is_symlink(), "independent directory")
    entries = list(independent_dir.iterdir())
    require(
        all(entry.is_file() and not entry.is_symlink() for entry in entries),
        "independent directory contains a non-regular entry",
    )
    actual_names = {entry.name for entry in entries}
    require(actual_names == expected_independent_names, "independent artifact set differs")

    independent_paths = {
        name: independent_dir / name for name in sorted(expected_independent_names)
    }
    independent_bytes = {
        name: regular_bytes(path, f"independent {name}")
        for name, path in independent_paths.items()
    }
    primary_paths = {
        "primary_analysis": primary_analysis_path,
        "primary_bandwidth": primary_bandwidth_path,
        "primary_bindings": primary_bindings_path,
    }
    primary_bytes = {
        name: regular_bytes(path, name) for name, path in primary_paths.items()
    }
    manifest = strict_json(independent_bytes["INPUT-MANIFEST.json"], "independent manifest")
    independent = strict_json(independent_bytes["SECOND-ANALYST.json"], "independent result")
    expectations = strict_json(
        independent_bytes["SECOND-ANALYST-BINDINGS.json"],
        "independent binding expectations",
    )
    primary = strict_json(primary_bytes["primary_analysis"], "primary analysis")
    try:
        primary_tex = primary_bytes["primary_bindings"].decode("utf-8")
    except UnicodeDecodeError as error:
        raise ComparisonError(f"primary bindings: invalid UTF-8: {error}") from error

    discrepancies: list[str] = []
    if manifest.get("schema_version") != "lakehouse.second-analyst-input-manifest.v1":
        add_discrepancy(discrepancies, "independent manifest schema")
    if independent.get("schema_version") != "lakehouse.second-analyst.v1":
        add_discrepancy(discrepancies, "independent result schema")
    if independent.get("complete") is not True or independent.get("admitted") is not True:
        add_discrepancy(discrepancies, "independent result was not admitted")
    if independent.get("discrepancies") != []:
        add_discrepancy(discrepancies, "independent result contains discrepancies")
    manifest_hash = sha256(independent_bytes["INPUT-MANIFEST.json"])
    if independent.get("input_manifest_sha256") != manifest_hash:
        add_discrepancy(discrepancies, "independent manifest digest differs")
    implementation = manifest.get("implementation")
    if not isinstance(implementation, dict) or independent.get(
        "implementation_sha256"
    ) != implementation.get("sha256"):
        add_discrepancy(discrepancies, "independent implementation digest differs")
    items = independent.get("reproduction_items")
    if not isinstance(items, dict) or len(items) != 10 or not all(
        value is True for value in items.values()
    ):
        add_discrepancy(discrepancies, "independent ten-item reproduction is incomplete")
    if independent.get("storage_unchanged") is not True:
        add_discrepancy(discrepancies, "independent storage-unchanged decision is false")
    projection = independent.get("analysis_projection")
    if not isinstance(projection, dict):
        add_discrepancy(discrepancies, "independent analysis projection is absent")
    else:
        compare_values(projection, primary, "analysis", discrepancies)
    row_count = projection.get("run_sheet_row_count") if isinstance(projection, dict) else None
    expected_csv_header = (
        R10_EXPECTED_CSV_HEADER if row_count == 12 else R09_EXPECTED_CSV_HEADER
    )
    if row_count not in {12, 30}:
        add_discrepancy(discrepancies, "independent analysis design is unknown")
    compare_csv(
        independent_bytes["SECOND-ANALYST-BANDWIDTH.csv"],
        primary_bytes["primary_bandwidth"],
        discrepancies,
        expected_csv_header,
    )
    validate_bindings(primary_tex, expectations, discrepancies, row_count)

    sources = {
        name: input_identity(independent_paths[name], data)
        for name, data in independent_bytes.items()
    }
    sources.update(
        {
            name: input_identity(primary_paths[name], data)
            for name, data in primary_bytes.items()
        }
    )
    decision: dict[str, Any] = {
        "schema_version": "lakehouse.second-analyst-comparison.v1",
        "complete": True,
        "admitted": not discrepancies,
        "discrepancies": discrepancies,
        "checks": {
            "independent_integrity": not any(
                item.startswith("independent") for item in discrepancies
            ),
            "analysis_projection_equal": not any(
                item.startswith("analysis") for item in discrepancies
            ),
            "bandwidth_csv_equal": not any(
                item.startswith("bandwidth CSV")
                or item.startswith("primary bandwidth CSV")
                or item.startswith("independent bandwidth CSV")
                for item in discrepancies
            ),
            "bindings_admitted": not any(
                item.startswith("binding ")
                or item.startswith("unexpected result binding")
                or item.startswith("MeasuredResultBindings")
                for item in discrepancies
            ),
        },
        "inputs": sources,
    }
    artifacts = {
        "SECOND-ANALYST-COMPARISON.json": json_bytes(decision),
        "SECOND-ANALYST-REPORT.md": comparison_report(decision),
    }
    return decision, artifacts


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--independent-dir", type=Path, required=True)
    parser.add_argument("--primary-analysis", type=Path, required=True)
    parser.add_argument("--primary-bandwidth", type=Path, required=True)
    parser.add_argument("--primary-bindings", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    decision, artifacts = compare_artifacts(
        args.independent_dir,
        args.primary_analysis,
        args.primary_bandwidth,
        args.primary_bindings,
    )
    try:
        publish_directory(args.output_dir, artifacts)
    except ReproductionError as error:
        raise ComparisonError(str(error)) from error
    return 0 if decision["admitted"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ComparisonError as error:
        print(f"independent comparison rejected: {error}", file=sys.stderr)
        raise SystemExit(1)
