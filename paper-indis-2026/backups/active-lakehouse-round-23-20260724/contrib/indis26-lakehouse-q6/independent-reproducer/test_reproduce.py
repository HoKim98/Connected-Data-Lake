#!/usr/bin/env python3
"""Synthetic-only tests for the independent reproducer and comparator."""

from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path


MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

import compare  # noqa: E402
import reproduce  # noqa: E402


def synthetic_rows() -> list[reproduce.RunRow]:
    rows: list[reproduce.RunRow] = []
    global_order = 1
    for experiment, orders in (
        ("core", reproduce.CORE_ORDERS),
        ("practical", reproduce.PRACTICAL_ORDERS),
    ):
        for cycle, order in enumerate(orders, 1):
            for position, path in enumerate(order, 1):
                depth = {
                    reproduce.PATH_A: None,
                    reproduce.PATH_B: 1,
                    reproduce.PATH_C: 8,
                }[path]
                rows.append(
                    reproduce.RunRow(
                        global_order=global_order,
                        record_id=f"synthetic-record-{global_order:02d}",
                        experiment=experiment,
                        cycle=cycle,
                        position=position,
                        path=path,
                        max_in_flight_depth=depth,
                        warmup_id=f"synthetic-warmup-{global_order:02d}",
                    )
                )
                global_order += 1
    return rows


def synthetic_records() -> list[reproduce.Record]:
    rows = synthetic_rows()
    records: list[reproduce.Record] = []
    previous_end = 0
    ranges = ((0, "synthetic.parquet", 0, 4096),)
    for row in rows:
        offset = row.cycle * 1_000_000
        if row.experiment == "core":
            elapsed = {
                reproduce.PATH_B: 2_000_000_000,
                reproduce.PATH_C: 1_000_000_000,
            }[row.path] + offset
            traffic = 500_000_000 + offset
        else:
            elapsed = {
                reproduce.PATH_A: 3_000_000_000,
                reproduce.PATH_B: 2_000_000_000,
                reproduce.PATH_C: 1_000_000_000,
            }[row.path] + offset
            traffic = {
                reproduce.PATH_A: 3 * reproduce.BYTES_PER_GIB,
                reproduce.PATH_B: 2 * reproduce.BYTES_PER_GIB,
                reproduce.PATH_C: reproduce.BYTES_PER_GIB,
            }[row.path] + offset
        warmup_completed = previous_end + 1
        timed_started = warmup_completed + 1
        start = timed_started + 1
        end = start + elapsed
        samples = [
            reproduce.Sample(0, start, 0, 0),
            reproduce.Sample(1, end, traffic, 0),
        ]
        records.append(
            reproduce.Record(
                row=row,
                elapsed_ns=elapsed,
                traffic_bytes=traffic,
                samples=samples,
                scalar=("decimal128(38,4)", 4, 123456),
                expected_ranges=ranges,
                submitted_ranges=None if row.path == reproduce.PATH_A else ranges,
                operation_without_depth={"query": "synthetic-q6"},
                max_in_flight_depth=row.max_in_flight_depth,
                warmup_completed_ns=warmup_completed,
                timed_process_started_ns=timed_started,
                measurement_start_ns=start,
                measurement_end_ns=end,
            )
        )
        previous_end = end
    return records


def semantic_body(contract: dict[str, object]) -> str:
    required = [str(item) for item in contract.get("required", [])]
    base = " ".join(required) or "Registered result"
    if "row_count" in contract:
        return base + " " + " ".join(r"\\" for _ in range(int(contract["row_count"])))
    if "sentence_count" in contract:
        count = int(contract["sentence_count"])
    elif "sentence_range" in contract:
        count = int(contract["sentence_range"][0])  # type: ignore[index]
    else:
        return base
    sentences = [base + "."]
    sentences.extend(f"Registered synthetic sentence {index}." for index in range(2, count + 1))
    return " ".join(sentences)


def binding_document(expectations: dict[str, object]) -> str:
    exact = expectations["exact_values"]
    semantic = expectations["semantic_contracts"]
    assert isinstance(exact, dict)
    assert isinstance(semantic, dict)
    lines = [r"\def\MeasuredResultBindings{1}"]
    for name in reproduce.REQUIRED_BINDINGS + reproduce.AUXILIARY_BINDINGS:
        if name in exact:
            body = exact[name]
        else:
            body = semantic_body(semantic[name])
        lines.append(rf"\newcommand{{\{name}}}{{{body}}}")
    return "\n".join(lines) + "\n"


class ScheduleTests(unittest.TestCase):
    def test_registered_schedule_is_exact(self) -> None:
        rows = synthetic_rows()
        reproduce.validate_schedule(rows)
        rows[0], rows[1] = rows[1], rows[0]
        with self.assertRaises(reproduce.ReproductionError):
            reproduce.validate_schedule(rows)


class CalculationTests(unittest.TestCase):
    def test_overlap_weighted_trace_has_exact_area(self) -> None:
        row = synthetic_rows()[0]
        record = reproduce.Record(
            row=row,
            elapsed_ns=150_000_000,
            traffic_bytes=150,
            samples=[
                reproduce.Sample(0, 10, 0, 0),
                reproduce.Sample(1, 50_000_010, 50, 0),
                reproduce.Sample(2, 150_000_010, 150, 0),
            ],
            scalar=("decimal", 4, 1),
            expected_ranges=((0, "x", 0, 1),),
            submitted_ranges=((0, "x", 0, 1),),
            operation_without_depth={},
            max_in_flight_depth=1,
            warmup_completed_ns=1,
            timed_process_started_ns=2,
            measurement_start_ns=10,
            measurement_end_ns=150_000_010,
        )
        bins = reproduce.record_bins(record, 2)
        self.assertEqual(bins, [Fraction(1, 125_000), Fraction(1, 250_000)])
        self.assertEqual(sum(bins) * reproduce.BIN_NS / 8, 150)

    def test_complete_synthetic_reproduction(self) -> None:
        result = reproduce.analyze_records(
            synthetic_records(), "2026-07-24T00:00:00Z"
        )
        self.assertTrue(all(result["reproduction_items"].values()))
        self.assertTrue(
            result["analysis_projection"]["gates"]["complete_acceleration_admitted"]
        )
        tests = result["_calculation"]["tests"]
        self.assertEqual(tests["core-B-minus-C-elapsed"]["numerator"], 1)
        self.assertEqual(tests["practical-A-minus-C-traffic"]["numerator"], 1)
        self.assertEqual(tests["practical-A-minus-C-elapsed"]["numerator"], 1)

    def test_exact_bin_edge_does_not_create_an_extra_bin(self) -> None:
        records = synthetic_records()
        for record in records:
            if record.row.experiment == "practical":
                record.elapsed_ns = {
                    reproduce.PATH_A: 300,
                    reproduce.PATH_B: 200,
                    reproduce.PATH_C: 100,
                }[record.row.path] * reproduce.BIN_NS
                record.measurement_end_ns = (
                    record.measurement_start_ns + record.elapsed_ns
                )
                record.samples[-1] = reproduce.Sample(
                    1,
                    record.measurement_end_ns,
                    record.traffic_bytes,
                    0,
                )
        previous_end = 0
        for record in records:
            record.warmup_completed_ns = previous_end + 1
            record.timed_process_started_ns = record.warmup_completed_ns + 1
            shift = record.timed_process_started_ns + 1 - record.measurement_start_ns
            record.measurement_start_ns += shift
            record.measurement_end_ns += shift
            record.samples = [
                reproduce.Sample(
                    sample.sequence,
                    sample.monotonic_ns + shift,
                    sample.rx_bytes,
                    sample.tx_bytes,
                )
                for sample in record.samples
            ]
            previous_end = record.measurement_end_ns
        result = reproduce.analyze_records(records, "2026-07-24T00:00:00Z")
        trace = result["analysis_projection"]["practical_bandwidth"]
        self.assertEqual(trace["zero_padded_through_ns"], 300 * reproduce.BIN_NS)
        self.assertEqual(len(trace["paths"][reproduce.PATH_A]), 300)


class ComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.result = reproduce.analyze_records(
            synthetic_records(), "2026-07-24T00:00:00Z"
        )
        self.expectations = reproduce.binding_expectations(self.result)

    def test_balanced_tex_parser_and_duplicate_detection(self) -> None:
        source = (
            r"\def\MeasuredResultBindings{1}"
            "\n"
            r"\newcommand{\Nested}{outer {inner} and \{literal\}}"
            "\n"
            r"\renewcommand{\Nested}{second}"
        )
        values, counts = compare.parse_tex_macros(source)
        self.assertEqual(values["Nested"], r"outer {inner} and \{literal\}")
        self.assertEqual(counts["Nested"], 2)
        self.assertEqual(values["MeasuredResultBindings"], "1")

    def test_recursive_numeric_tolerance(self) -> None:
        discrepancies: list[str] = []
        compare.compare_values({"x": 1.0}, {"x": 1.0 + 5e-13}, "root", discrepancies)
        self.assertEqual(discrepancies, [])
        compare.compare_values({"x": 1.0}, {"x": 1.1}, "root", discrepancies)
        self.assertTrue(discrepancies)

    def test_full_synthetic_comparison_accepts_then_rejects_difference(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            independent_dir = root / "independent"
            independent_dir.mkdir()
            primary_dir = root / "primary"
            primary_dir.mkdir()
            manifest = {
                "schema_version": "indis26.second-analyst-input-manifest.v1",
                "implementation": {"path": "synthetic", "sha256": "a" * 64},
                "inputs": {"synthetic": {"sha256": "b" * 64, "size_bytes": 1}},
            }
            manifest_bytes = reproduce.json_bytes(manifest)
            independent = reproduce.serializable_result(self.result)
            independent.update(
                {
                    "schema_version": "indis26.second-analyst.v1",
                    "complete": True,
                    "admitted": True,
                    "discrepancies": [],
                    "implementation_sha256": "a" * 64,
                    "input_manifest_sha256": reproduce.sha256(manifest_bytes),
                }
            )
            (independent_dir / "INPUT-MANIFEST.json").write_bytes(manifest_bytes)
            (independent_dir / "SECOND-ANALYST.json").write_bytes(
                reproduce.json_bytes(independent)
            )
            bandwidth = reproduce.bandwidth_csv_bytes(self.result)
            (independent_dir / "SECOND-ANALYST-BANDWIDTH.csv").write_bytes(bandwidth)
            (independent_dir / "SECOND-ANALYST-BINDINGS.json").write_bytes(
                reproduce.json_bytes(self.expectations)
            )
            primary_analysis = primary_dir / "ANALYSIS.json"
            primary_bandwidth = primary_dir / "BANDWIDTH.csv"
            primary_bindings = primary_dir / "RESULTS.tex"
            primary_analysis.write_bytes(
                reproduce.json_bytes(self.result["analysis_projection"])
            )
            primary_bandwidth.write_bytes(bandwidth)
            primary_bindings.write_text(
                binding_document(self.expectations), encoding="utf-8"
            )

            decision, _ = compare.compare_artifacts(
                independent_dir,
                primary_analysis,
                primary_bandwidth,
                primary_bindings,
            )
            self.assertTrue(decision["admitted"], decision["discrepancies"])

            changed = copy.deepcopy(self.result["analysis_projection"])
            changed["conditions"][0]["elapsed_ns"]["mean"] += 1_000_000
            primary_analysis.write_bytes(reproduce.json_bytes(changed))
            decision, _ = compare.compare_artifacts(
                independent_dir,
                primary_analysis,
                primary_bandwidth,
                primary_bindings,
            )
            self.assertFalse(decision["admitted"])
            self.assertTrue(
                any("analysis.conditions[0]" in item for item in decision["discrepancies"])
            )

    def test_abstract_statistical_language_is_rejected(self) -> None:
        tex = binding_document(self.expectations).replace(
            r"\newcommand{\AbstractResultSentence}{",
            r"\newcommand{\AbstractResultSentence}{p-value ",
            1,
        )
        discrepancies: list[str] = []
        compare.validate_bindings(tex, self.expectations, discrepancies)
        self.assertTrue(any("statistical language" in item for item in discrepancies))


if __name__ == "__main__":
    unittest.main()
