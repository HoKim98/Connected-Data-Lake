#!/usr/bin/env python3
"""Compare 105 direct and own-driver Qwen PE phase records at 95% confidence."""

import argparse
import csv
import json
import math
import re
import runpy
import statistics
from pathlib import Path


BENCH = runpy.run_path(str(Path(__file__).with_name("bench-dual-npu-equivalence.py")))
WARMUPS = 5
SAMPLES = 100
MARGIN = 0.05
METRICS = (
    "http_us", "matmul_total_us", "gemv_total_us", "other_us",
    "matmul_upload_us", "matmul_launch_us", "matmul_download_us",
    "matmul_reduce_us", "matmul_expected_us", "matmul_correction_us",
    "gemv_setup_us", "gemv_pack_us", "gemv_weight_write_us",
    "gemv_launch_us", "gemv_tile_read_us", "gemv_tile_reduce_us",
    "gemv_output_read_us", "gemv_expected_us", "gemv_correction_us",
    "pe_launch_us", "upload_and_setup_us", "download_us",
    "host_expected_us", "npu_correction_us", "packing_us",
)
FIELDS = ("phase", "pair", "route", "request_sha256", "pe_state_log_offset",
          "matmul_calls", "gemv_calls") + METRICS
NUMBERS = re.compile(r"(\w+)=(\d+)")


def phase_numbers(window: bytes, label: bytes) -> list[dict[str, int]]:
    return [
        {key: int(value) for key, value in NUMBERS.findall(
            line.decode("utf-8", "replace")
        )}
        for line in window.splitlines() if label in line
    ]


def summarize_trial(record: dict, start: int, log: bytes) -> dict:
    end = int(record["pe_state_log_offset"])
    if end <= start or end > len(log):
        raise ValueError(f"PE log offset for {record['route']} {record['phase']} {record['pair']}")
    window = log[start:end]
    matmul = phase_numbers(window, b"RNGD matmul phase ")
    gemv = phase_numbers(window, b"RNGD phase profile ")
    if record["phase"] == "sample" and (not matmul or not gemv):
        raise ValueError(f"NPU phases missing for {record['route']} "
                         f"{record['phase']} {record['pair']}")
    total = lambda rows, field: sum(item.get(field, 0) for item in rows)
    http_us = round(float(record["total_s"]) * 1_000_000)
    matmul_total = total(matmul, "total_us")
    gemv_total = total(gemv, "total_us")
    values = {
        "http_us": http_us,
        "matmul_total_us": matmul_total,
        "gemv_total_us": gemv_total,
        "other_us": http_us - matmul_total - gemv_total,
        "matmul_upload_us": total(matmul, "upload_us"),
        "matmul_launch_us": total(matmul, "launch_us"),
        "matmul_download_us": total(matmul, "download_us"),
        "matmul_reduce_us": total(matmul, "reduce_us"),
        "matmul_expected_us": total(matmul, "expected_us"),
        "matmul_correction_us": total(matmul, "correction_us"),
        "gemv_setup_us": total(gemv, "setup_us"),
        "gemv_pack_us": total(gemv, "pack_us"),
        "gemv_weight_write_us": total(gemv, "weight_write_us"),
        "gemv_launch_us": total(gemv, "launch_us"),
        "gemv_tile_read_us": total(gemv, "tile_read_us"),
        "gemv_tile_reduce_us": total(gemv, "tile_reduce_us"),
        "gemv_output_read_us": total(gemv, "output_read_us"),
        "gemv_expected_us": total(gemv, "expected_us"),
        "gemv_correction_us": total(gemv, "correction_us"),
    }
    values.update({
        "pe_launch_us": values["matmul_launch_us"] + values["gemv_launch_us"],
        "upload_and_setup_us": values["matmul_upload_us"]
            + values["gemv_setup_us"] + values["gemv_weight_write_us"],
        "download_us": values["matmul_download_us"]
            + values["gemv_tile_read_us"] + values["gemv_output_read_us"],
        "host_expected_us": values["matmul_expected_us"] + values["gemv_expected_us"],
        "npu_correction_us": values["matmul_correction_us"]
            + values["gemv_correction_us"],
        "packing_us": total(matmul, "weight_us") + values["gemv_pack_us"],
    })
    if values["other_us"] < 0 or any(value < 0 for value in values.values()):
        raise ValueError(f"negative phase duration at {record['route']} "
                         f"{record['phase']} {record['pair']}")
    return {
        "phase": record["phase"], "pair": int(record["pair"]),
        "route": record["route"], "request_sha256": record["request_sha256"],
        "pe_state_log_offset": end,
        "matmul_calls": len(matmul), "gemv_calls": len(gemv), **values,
    }


def compare_phase(metric: str, pairs: dict) -> dict:
    direct = [pairs[pair, "direct"][metric] for pair in range(1, SAMPLES + 1)]
    driver = [pairs[pair, "driver"][metric] for pair in range(1, SAMPLES + 1)]
    result = {
        "direct_mean_us": statistics.fmean(direct),
        "driver_mean_us": statistics.fmean(driver),
        "direct_median_us": statistics.median(direct),
        "driver_median_us": statistics.median(driver),
    }
    if all(value == 0 for value in direct + driver):
        return {**result, "verdict": "equal_zero", "equivalent_at_95_ci": True}
    if min(direct + driver) <= 0:
        return {**result, "verdict": "nonpositive_or_unmatched",
                "equivalent_at_95_ci": False}
    ratios = [math.log(a) - math.log(b) for a, b in zip(direct, driver)]
    classic, hac = BENCH["mean_variance_hac"](ratios)
    se = math.sqrt(max(classic, hac))
    mean = statistics.fmean(ratios)
    critical = BENCH["student_quantile"](0.975, SAMPLES - 1)
    lower = math.exp(mean - critical * se)
    upper = math.exp(mean + critical * se)
    low_bound, high_bound = 1 - MARGIN, 1 + MARGIN
    if se:
        p_low = 1 - BENCH["student_cdf"](
            (mean - math.log(low_bound)) / se, SAMPLES - 1
        )
        p_high = BENCH["student_cdf"](
            (mean - math.log(high_bound)) / se, SAMPLES - 1
        )
    else:
        p_low = float(mean <= math.log(low_bound))
        p_high = float(mean >= math.log(high_bound))
    equivalent = lower >= low_bound and upper <= high_bound
    return {
        **result, "geometric_mean_ratio": math.exp(mean),
        "confidence_95_ratio": [lower, upper],
        "equivalence_bounds": [low_bound, high_bound],
        "tost_p_value": max(p_low, p_high),
        "equivalent_at_95_ci": equivalent,
        "verdict": "equivalent" if equivalent else (
            "direct_significantly_slower" if lower > high_bound else
            "direct_significantly_faster" if upper < low_bound else "inconclusive"
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--direct-pe-log", type=Path, required=True)
    parser.add_argument("--driver-pe-log", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.csv.open(newline="", encoding="utf-8") as source:
        records = list(csv.DictReader(source))
    if len(records) != 2 * (WARMUPS + SAMPLES):
        raise ValueError("phase comparison requires 5+100 records per route")
    rows = []
    for route, path in (("direct", args.direct_pe_log), ("driver", args.driver_pe_log)):
        log = path.read_bytes()
        route_rows = sorted(
            (row for row in records if row["route"] == route),
            key=lambda row: (row["phase"] != "warmup", int(row["pair"])),
        )
        if len(route_rows) != WARMUPS + SAMPLES:
            raise ValueError(f"route record count: {route}")
        first_offset = int(route_rows[0]["pe_state_log_offset"])
        earlier_states = list(BENCH["PE_STATE"].finditer(log, 0, first_offset))
        previous_offset = earlier_states[-1].start() if earlier_states else 0
        for record in route_rows:
            rows.append(summarize_trial(record, previous_offset, log))
            previous_offset = int(record["pe_state_log_offset"])
    paired = {(row["phase"], row["pair"], row["route"]): row for row in rows}
    if len(paired) != len(rows):
        raise ValueError("trial keys must be unique")
    for phase, count in (("warmup", WARMUPS), ("sample", SAMPLES)):
        for pair in range(1, count + 1):
            direct = paired[phase, pair, "direct"]
            driver = paired[phase, pair, "driver"]
            checked = ("request_sha256", "matmul_calls", "gemv_calls") \
                if phase == "sample" else ("request_sha256",)
            for field in checked:
                if direct[field] != driver[field]:
                    raise ValueError(f"phase workload differs at {phase} {pair}: {field}")
    samples = {(row["pair"], row["route"]): row for row in rows
               if row["phase"] == "sample"}
    comparisons = {metric: compare_phase(metric, samples) for metric in METRICS}
    result = {
        "source_csv": str(args.csv),
        "source_csv_sha256": BENCH["file_sha256"](args.csv),
        "direct_pe_log_sha256": BENCH["file_sha256"](args.direct_pe_log),
        "driver_pe_log_sha256": BENCH["file_sha256"](args.driver_pe_log),
        "warmups_per_route": WARMUPS, "measured_pairs": SAMPLES,
        "method": "paired log-latency Student t, Bartlett HAC lag 5 standard-error floor, 95% CI, +/-5% equivalence",
        "same_function_call_counts_and_requests_all_105": True,
        "all_phases_equivalent_at_95_ci": all(
            comparison["equivalent_at_95_ci"] for comparison in comparisons.values()
        ),
        "phases": comparisons,
    }
    args.output.mkdir(parents=True, exist_ok=False)
    with (args.output / "phase_rows.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda row: (
            row["phase"] != "warmup", row["pair"], row["route"]
        )))
    (args.output / "phase_equivalence.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
