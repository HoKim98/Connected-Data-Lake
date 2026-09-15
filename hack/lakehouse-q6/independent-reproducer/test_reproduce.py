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


def synthetic_r10_rows() -> list[reproduce.RunRow]:
    rows: list[reproduce.RunRow] = []
    global_order = 1
    for cycle, order in enumerate(reproduce.R10_ORDERS, 1):
        for position, path in enumerate(order, 1):
            suffix = "A" if path == reproduce.PATH_A else "C"
            identity = f"network-c{cycle:02d}-p{position}-{suffix}"
            rows.append(
                reproduce.RunRow(
                    global_order=global_order,
                    record_id=f"R{global_order:03d}-{identity}",
                    experiment="practical",
                    cycle=cycle,
                    position=position,
                    path=path,
                    max_in_flight_depth=None if path == reproduce.PATH_A else 8,
                    warmup_id=f"W{global_order:03d}-{identity}",
                )
            )
            global_order += 1
    return rows


def synthetic_r10_records() -> list[reproduce.Record]:
    records: list[reproduce.Record] = []
    previous_end = 0
    ranges = ((0, "synthetic.parquet", 0, 4096),)
    for row in synthetic_r10_rows():
        offset = row.cycle * 1_000_000
        elapsed = (
            3_000_000_000 if row.path == reproduce.PATH_A else 1_000_000_000
        ) + offset
        traffic = (
            3 * reproduce.BYTES_PER_GIB
            if row.path == reproduce.PATH_A
            else reproduce.BYTES_PER_GIB
        ) + offset
        warmup_completed = previous_end + 1
        timed_started = warmup_completed + 1
        start = timed_started + 1
        end = start + elapsed
        submitted = None if row.path == reproduce.PATH_A else ranges
        records.append(
            reproduce.Record(
                row=row,
                elapsed_ns=elapsed,
                traffic_bytes=traffic,
                samples=[
                    reproduce.Sample(0, start, 0, 0),
                    reproduce.Sample(1, end, traffic, 0),
                ],
                scalar=("decimal128(38,4)", 4, 123456),
                expected_ranges=ranges,
                submitted_ranges=submitted,
                operation_without_depth={
                    "query": "synthetic-q6",
                    **({"submission_sequence": "synthetic"} if submitted else {}),
                },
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
    names = tuple(expectations["required_bindings"]) + tuple(
        expectations["auxiliary_bindings"]
    )
    for name in names:
        if name in exact:
            body = exact[name]
        else:
            body = semantic_body(semantic[name])
        lines.append(rf"\newcommand{{\{name}}}{{{body}}}")
    return "\n".join(lines) + "\n"


def capture_round_entry(**changes: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "round_id": "round-23",
        "phase": "measurement",
        "ledger_path": "TIME-LEDGER-ROUND-23.md",
        "start_utc": "2026-07-24T20:00:00.100Z",
        "end_utc": "2026-07-24T20:00:01.200Z",
        "start_monotonic_seconds": 100.25,
        "end_monotonic_seconds": 101.5,
        "coding_charge_seconds": 1.25,
        "exempt_experiment_runtime_seconds": 2.5,
        "coding_charge_within_3600_seconds": True,
        "background_handoff": True,
        "result_access_deferred": True,
    }
    entry.update(changes)
    return entry


def capture_ledger(**changes: str) -> str:
    values = {
        "status": "Round 23 closed; synthetic ledger sealed",
        "start_utc": "2026-07-24T20:00:00.100Z",
        "end_utc": "2026-07-24T20:00:01.200Z",
        "start_monotonic": "100.25 s",
        "end_monotonic": "101.50 s",
        "coding_charge": "1.25 s",
        "experiment_runtime": "2.50 s",
        "background_handoff": "yes",
        "result_access_deferred": "yes",
    }
    values.update(changes)
    return "\n".join(
        (
            "# Synthetic coding ledger",
            f"- Status: {values['status']}",
            f"- Start UTC: `{values['start_utc']}`",
            f"- End UTC: `{values['end_utc']}`",
            f"- Start monotonic time: `{values['start_monotonic']}`",
            f"- End monotonic time: `{values['end_monotonic']}`",
            f"- Total coding charged: `{values['coding_charge']}`",
            f"- Exempt experiment runtime: `{values['experiment_runtime']}`",
            f"- Background workload handed off: {values['background_handoff']}",
            "- Background result access deferred to a later round: "
            f"{values['result_access_deferred']}",
            "",
        )
    )


class LedgerTests(unittest.TestCase):
    def test_strict_ledger_matches_capture_exactly(self) -> None:
        parsed = reproduce.validate_capture_ledger_entry(
            capture_round_entry(), capture_ledger()
        )
        self.assertEqual(parsed.start_utc, "2026-07-24T20:00:00.100Z")
        self.assertEqual(parsed.end_utc, "2026-07-24T20:00:01.200Z")
        self.assertEqual(parsed.start_monotonic_seconds, reproduce.Decimal("100.25"))
        self.assertEqual(parsed.end_monotonic_seconds, reproduce.Decimal("101.50"))
        self.assertEqual(parsed.coding_charge_seconds, reproduce.Decimal("1.25"))
        self.assertEqual(
            parsed.exempt_experiment_runtime_seconds, reproduce.Decimal("2.50")
        )
        self.assertTrue(parsed.background_handoff)
        self.assertTrue(parsed.result_access_deferred)

    def test_every_required_label_and_charge_label_are_unique(self) -> None:
        source = capture_ledger()
        required_lines = [
            line
            for line in source.splitlines()
            if line.startswith(
                (
                    "- Status:",
                    "- Start UTC:",
                    "- End UTC:",
                    "- Start monotonic time:",
                    "- End monotonic time:",
                    "- Total coding charged:",
                    "- Exempt experiment runtime:",
                    "- Background workload handed off:",
                    "- Background result access deferred to a later round:",
                )
            )
        ]
        self.assertEqual(len(required_lines), 9)
        for line in required_lines:
            with self.subTest(line=line):
                with self.assertRaises(reproduce.ReproductionError):
                    reproduce.validate_capture_ledger_entry(
                        capture_round_entry(), source + line + "\n"
                    )
                missing = "\n".join(
                    candidate
                    for candidate in source.splitlines()
                    if candidate != line
                )
                with self.assertRaises(reproduce.ReproductionError):
                    reproduce.validate_capture_ledger_entry(
                        capture_round_entry(), missing
                    )
        with self.assertRaises(reproduce.ReproductionError):
            reproduce.validate_capture_ledger_entry(
                capture_round_entry(), source + "- Coding charged: `1.25 s`\n"
            )

    def test_closed_number_and_boolean_grammar_is_fail_closed(self) -> None:
        invalid_ledgers = (
            capture_ledger(status="Round 23 active"),
            capture_ledger(status="Round 23 closedish"),
            capture_ledger(status="Round x closed"),
            capture_ledger(start_monotonic="100.25"),
            capture_ledger(start_monotonic="100.25 seconds"),
            capture_ledger(start_monotonic="100.25 s extra"),
            capture_ledger(start_monotonic="NaN s"),
            capture_ledger(background_handoff="yes please"),
            capture_ledger(result_access_deferred="no later"),
        )
        for source in invalid_ledgers:
            with self.subTest(source=source):
                with self.assertRaises(reproduce.ReproductionError):
                    reproduce.validate_capture_ledger_entry(
                        capture_round_entry(), source
                    )

        invalid_states = (
            (
                capture_round_entry(coding_charge_seconds=-0.01),
                capture_ledger(coding_charge="-0.01 s"),
            ),
            (
                capture_round_entry(coding_charge_seconds=3600.01),
                capture_ledger(coding_charge="3600.01 s"),
            ),
            (
                capture_round_entry(exempt_experiment_runtime_seconds=-0.01),
                capture_ledger(experiment_runtime="-0.01 s"),
            ),
            (
                capture_round_entry(result_access_deferred=False),
                capture_ledger(result_access_deferred="no"),
            ),
        )
        for entry, source in invalid_states:
            with self.subTest(entry=entry):
                with self.assertRaises(reproduce.ReproductionError):
                    reproduce.validate_capture_ledger_entry(entry, source)

    def test_utc_and_monotonic_order_hold_within_and_across_rounds(self) -> None:
        first = reproduce.validate_capture_ledger_entry(
            capture_round_entry(), capture_ledger()
        )
        second_entry = capture_round_entry(
            round_id="round-24",
            ledger_path="TIME-LEDGER-ROUND-24.md",
            start_utc="2026-07-24T20:00:02.123456789Z",
            end_utc="2026-07-24T20:00:03.987654321Z",
            start_monotonic_seconds=102.25,
            end_monotonic_seconds=103.5,
        )
        second_ledger = capture_ledger(
            status="Round 24 closed",
            start_utc="2026-07-24T20:00:02.123456789Z",
            end_utc="2026-07-24T20:00:03.987654321Z",
            start_monotonic="102.25 s",
            end_monotonic="103.50 s",
        )
        reproduce.validate_capture_ledger_entry(
            second_entry,
            second_ledger,
            first.end_utc_order,
            first.end_monotonic_seconds,
        )

        invalid_pairs = (
            (
                capture_round_entry(start_utc="2026-07-24T20:00:01.100Z"),
                capture_ledger(start_utc="2026-07-24T20:00:01.100Z"),
            ),
            (
                capture_round_entry(start_monotonic_seconds=101.25),
                capture_ledger(start_monotonic="101.25 s"),
            ),
            (
                capture_round_entry(
                    start_utc="2026-07-24T20:00:02+00:00",
                    end_utc="2026-07-24T20:00:03+00:00",
                ),
                capture_ledger(
                    start_utc="2026-07-24T20:00:02+00:00",
                    end_utc="2026-07-24T20:00:03+00:00",
                ),
            ),
            (
                capture_round_entry(
                    start_utc="2026-07-24T20:00:02Z",
                    end_utc="2026-07-24T20:00:01Z",
                ),
                capture_ledger(
                    start_utc="2026-07-24T20:00:02Z",
                    end_utc="2026-07-24T20:00:01Z",
                ),
            ),
            (
                capture_round_entry(
                    start_monotonic_seconds=0.0,
                    end_monotonic_seconds=1.0,
                ),
                capture_ledger(
                    start_monotonic="0.0 s", end_monotonic="1.0 s"
                ),
            ),
            (
                capture_round_entry(
                    start_monotonic_seconds=102.0,
                    end_monotonic_seconds=101.0,
                ),
                capture_ledger(
                    start_monotonic="102.0 s", end_monotonic="101.0 s"
                ),
            ),
        )
        for entry, source in invalid_pairs:
            with self.subTest(entry=entry):
                with self.assertRaises(reproduce.ReproductionError):
                    reproduce.validate_capture_ledger_entry(
                        entry,
                        source,
                        first.end_utc_order,
                        first.end_monotonic_seconds,
                    )

    def test_every_derived_capture_field_is_bound(self) -> None:
        mutations = {
            "start_utc": "2026-07-24T20:00:00.101Z",
            "end_utc": "2026-07-24T20:00:01.201Z",
            "start_monotonic_seconds": 100.26,
            "end_monotonic_seconds": 101.51,
            "coding_charge_seconds": 1.26,
            "exempt_experiment_runtime_seconds": 2.51,
            "background_handoff": False,
            "result_access_deferred": False,
        }
        for field, changed_value in mutations.items():
            with self.subTest(field=field):
                entry = capture_round_entry()
                entry[field] = changed_value
                with self.assertRaises(reproduce.ReproductionError):
                    reproduce.validate_capture_ledger_entry(entry, capture_ledger())

        for field in ("background_handoff", "result_access_deferred"):
            with self.subTest(field=field, malformed_type=True):
                entry = capture_round_entry()
                entry[field] = 1
                with self.assertRaises(reproduce.ReproductionError):
                    reproduce.validate_capture_ledger_entry(entry, capture_ledger())


class ScheduleTests(unittest.TestCase):
    def test_registered_schedule_is_exact(self) -> None:
        rows = synthetic_rows()
        reproduce.validate_schedule(rows)
        rows[0], rows[1] = rows[1], rows[0]
        with self.assertRaises(reproduce.ReproductionError):
            reproduce.validate_schedule(rows)

    def test_only_measurement_rounds_have_invocation_artifacts(self) -> None:
        rounds = [
            {"round_id": "round-open", "phase": "opening"},
            {"round_id": "round-measure-a", "phase": "measurement"},
            {"round_id": "round-freeze", "phase": "freeze"},
            {"round_id": "round-measure-b", "phase": "measurement"},
            {"round_id": "round-close", "phase": "final-capture-closure"},
        ]
        self.assertEqual(
            reproduce.measurement_invocation_round_ids(rounds),
            {"round-measure-a", "round-measure-b"},
        )

    def test_r10_schedule_is_exact_and_fail_closed(self) -> None:
        rows = synthetic_r10_rows()
        reproduce.validate_schedule(rows)
        for field, value in (
            ("experiment", "network"),
            ("path", reproduce.PATH_EDMA),
            ("max_in_flight_depth", 1),
            ("record_id", "changed"),
        ):
            changed = copy.deepcopy(rows)
            object.__setattr__(changed[0], field, value)
            with self.subTest(field=field):
                with self.assertRaises(reproduce.ReproductionError):
                    reproduce.validate_schedule(changed)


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

    def test_exact_bin_edge_creates_the_registered_zero_padding_bin(self) -> None:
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
        self.assertEqual(trace["zero_padded_through_ns"], 301 * reproduce.BIN_NS)
        self.assertEqual(len(trace["paths"][reproduce.PATH_A]), 301)

    def test_r10_two_path_reproduction_has_two_joint_sign_flip_gates(self) -> None:
        result = reproduce.analyze_records(
            synthetic_r10_records(), "2026-07-25T00:00:00Z"
        )
        projection = result["analysis_projection"]
        self.assertEqual(projection["run_sheet_row_count"], 12)
        self.assertEqual(
            [(item["experiment"], item["path"]) for item in projection["conditions"]],
            [
                ("practical", reproduce.PATH_A),
                ("practical", reproduce.PATH_EDMA),
            ],
        )
        self.assertEqual(
            set(projection["practical_bandwidth"]["paths"]),
            {reproduce.PATH_A, reproduce.PATH_EDMA},
        )
        self.assertEqual(len(projection["paired_contrasts"]), 2)
        self.assertTrue(projection["gates"]["offload_operation_identity"])
        self.assertTrue(projection["gates"]["complete_acceleration_admitted"])
        self.assertEqual(
            set(result["_calculation"]["tests"]),
            {
                "practical-A-minus-C-traffic",
                "practical-A-minus-C-elapsed",
            },
        )
        for test in result["_calculation"]["tests"].values():
            self.assertEqual((test["numerator"], test["denominator"]), (1, 64))
        self.assertTrue(all(result["reproduction_items"].values()))

    def test_r10_binding_and_bandwidth_contract_has_no_legacy_path(self) -> None:
        result = reproduce.analyze_records(
            synthetic_r10_records(), "2026-07-25T00:00:00Z"
        )
        expectations = reproduce.binding_expectations(result)
        self.assertEqual(
            expectations["required_bindings"], list(reproduce.R10_REQUIRED_BINDINGS)
        )
        self.assertEqual(expectations["auxiliary_bindings"], [])
        self.assertTrue(
            expectations["exact_values"]["OffloadMeanTraffic"].endswith(r"\,KiB")
        )
        self.assertIn(
            "KiB [95\\% Student interval",
            expectations["semantic_values"]["c_traffic_interval"],
        )
        self.assertEqual(
            expectations["semantic_contracts"]["PracticalResultRows"]["row_count"],
            3,
        )
        registry = set(expectations["required_bindings"])
        self.assertIn("OffloadBandwidthCoordinates", registry)
        self.assertFalse(
            registry
            & {
                "SerialBandwidthCoordinates",
                "BatchBandwidthCoordinates",
                "CoreContrastRow",
            }
        )
        header = reproduce.bandwidth_csv_bytes(result).splitlines()[0].decode()
        self.assertEqual(
            header,
            "bin_index,bin_start_seconds,bin_end_seconds,"
            "A_compute_pulls_data_mean_gbps,C_wasm_edma_mean_gbps",
        )

    def test_r10_rejects_paired_operation_mismatch(self) -> None:
        records = synthetic_r10_records()
        offload = next(
            record for record in records if record.row.path == reproduce.PATH_EDMA
        )
        offload.operation_without_depth["query"] = "changed"
        with self.assertRaises(reproduce.ReproductionError):
            reproduce.analyze_records(records, "2026-07-25T00:00:00Z")

    def test_r10_joint_gate_fails_when_traffic_difference_disappears(self) -> None:
        records = synthetic_r10_records()
        conventional_by_cycle = {
            record.row.cycle: record
            for record in records
            if record.row.path == reproduce.PATH_A
        }
        for record in records:
            if record.row.path != reproduce.PATH_EDMA:
                continue
            traffic = conventional_by_cycle[record.row.cycle].traffic_bytes
            record.traffic_bytes = traffic
            record.samples[-1] = reproduce.Sample(
                record.samples[-1].sequence,
                record.samples[-1].monotonic_ns,
                traffic,
                0,
            )
        result = reproduce.analyze_records(records, "2026-07-25T00:00:00Z")
        gates = result["analysis_projection"]["gates"]
        self.assertFalse(gates["practical_traffic_probability_below_0_025"])
        self.assertFalse(gates["complete_acceleration_admitted"])
        self.assertFalse(result["reproduction_items"]["10_joint_acceleration_admission"])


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
                "schema_version": "lakehouse.second-analyst-input-manifest.v1",
                "implementation": {"path": "synthetic", "sha256": "a" * 64},
                "inputs": {"synthetic": {"sha256": "b" * 64, "size_bytes": 1}},
            }
            manifest_bytes = reproduce.json_bytes(manifest)
            independent = reproduce.serializable_result(self.result)
            independent.update(
                {
                    "schema_version": "lakehouse.second-analyst.v1",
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
        compare.validate_bindings(tex, self.expectations, discrepancies, 30)
        self.assertTrue(any("statistical language" in item for item in discrepancies))


class R10ComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.result = reproduce.analyze_records(
            synthetic_r10_records(), "2026-07-25T00:00:00Z"
        )
        self.expectations = reproduce.binding_expectations(self.result)

    def test_full_r10_comparison_accepts_two_path_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            independent_dir = root / "independent"
            independent_dir.mkdir()
            manifest = {
                "schema_version": "lakehouse.second-analyst-input-manifest.v1",
                "implementation": {"path": "synthetic", "sha256": "a" * 64},
                "inputs": {"synthetic": {"sha256": "b" * 64, "size_bytes": 1}},
            }
            manifest_bytes = reproduce.json_bytes(manifest)
            independent = reproduce.serializable_result(self.result)
            independent.update(
                {
                    "schema_version": "lakehouse.second-analyst.v1",
                    "complete": True,
                    "admitted": True,
                    "discrepancies": [],
                    "implementation_sha256": "a" * 64,
                    "input_manifest_sha256": reproduce.sha256(manifest_bytes),
                }
            )
            bandwidth = reproduce.bandwidth_csv_bytes(self.result)
            (independent_dir / "INPUT-MANIFEST.json").write_bytes(manifest_bytes)
            (independent_dir / "SECOND-ANALYST.json").write_bytes(
                reproduce.json_bytes(independent)
            )
            (independent_dir / "SECOND-ANALYST-BANDWIDTH.csv").write_bytes(bandwidth)
            (independent_dir / "SECOND-ANALYST-BINDINGS.json").write_bytes(
                reproduce.json_bytes(self.expectations)
            )
            primary_analysis = root / "ANALYSIS.json"
            primary_bandwidth = root / "BANDWIDTH.csv"
            primary_bindings = root / "RESULTS.tex"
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

    def test_r10_bindings_reject_legacy_macro(self) -> None:
        tex = binding_document(self.expectations) + (
            r"\newcommand{\SerialBandwidthCoordinates}{(0.000,0.00)}" + "\n"
        )
        discrepancies: list[str] = []
        compare.validate_bindings(tex, self.expectations, discrepancies, 12)
        self.assertTrue(
            any("unexpected result binding" in item for item in discrepancies)
        )

    def test_r10_design_rejects_r09_binding_registry_and_tex(self) -> None:
        legacy_result = reproduce.analyze_records(
            synthetic_records(), "2026-07-24T00:00:00Z"
        )
        legacy_expectations = reproduce.binding_expectations(legacy_result)
        discrepancies: list[str] = []
        compare.validate_bindings(
            binding_document(legacy_expectations),
            legacy_expectations,
            discrepancies,
            12,
        )
        self.assertTrue(
            any("registry differs for 12-row design" in item for item in discrepancies)
        )


if __name__ == "__main__":
    unittest.main()
