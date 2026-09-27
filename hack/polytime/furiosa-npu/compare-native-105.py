#!/usr/bin/env python3
"""Compare a completed dual NPU run with the saved 105-request native baseline.

The native driver rows and each PolyASM route contribute 100 measured HTTP
requests after five loading warmups. Independent runs use a Welch log-latency
interval with a Bartlett HAC variance floor for serial correlation.
"""

import argparse
import csv
import hashlib
import importlib.util
import json
import math
import statistics
from pathlib import Path


WARMUPS = 5
SAMPLES = 100
MARGIN = 0.05


def benchmark_module():
    source = Path(__file__).with_name("bench-dual-npu-equivalence.py")
    spec = importlib.util.spec_from_file_location("dual_npu_benchmark", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rows(path):
    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def native_driver_samples(path):
    data = rows(path)
    if len(data) != 2 * (WARMUPS + SAMPLES):
        raise ValueError("native baseline requires 105 records per route")
    expected = {(pair, route) for pair in range(1, WARMUPS + SAMPLES + 1)
                for route in ("gateway", "driver")}
    if {(int(row["pair"]), row["route"]) for row in data} != expected:
        raise ValueError("native baseline pair and route inventory differs")
    for row in data:
        pair = int(row["pair"])
        if row["discarded_warmup"] != str(pair <= WARMUPS):
            raise ValueError("native warmup labels differ from first five pairs")
        if row["http_code"] != "200" or float(row["elapsed_ms"]) <= 0:
            raise ValueError("native baseline has a failed HTTP request")
        for field in ("prompt_ids_equal", "generated_ids_equal"):
            if row[field] != "True":
                raise ValueError(f"native model comparison failed: {field}")
    measured = sorted(
        (row for row in data if row["route"] == "driver"
         and int(row["pair"]) > WARMUPS),
        key=lambda row: int(row["pair"]),
    )
    return data, measured


def route_samples(data, route):
    measured = sorted(
        (row for row in data if row["route"] == route
         and row["phase"] == "sample"),
        key=lambda row: int(row["pair"]),
    )
    if len(measured) != SAMPLES:
        raise ValueError(f"{route} requires 100 measured requests")
    return measured


def compare(native, route, module):
    native_logs = [math.log(float(row["elapsed_ms"]) / 1000) for row in native]
    route_logs = [math.log(float(row["total_s"])) for row in route]
    native_classical, native_hac = module.mean_variance_hac(native_logs)
    route_classical, route_hac = module.mean_variance_hac(route_logs)
    native_variance = max(native_classical, native_hac)
    route_variance = max(route_classical, route_hac)
    variance = native_variance + route_variance
    denominator = ((native_variance ** 2 + route_variance ** 2)
                   / (SAMPLES - 1))
    degrees = (variance ** 2 / denominator if denominator
               else float(2 * SAMPLES - 2))
    mean = statistics.fmean(route_logs) - statistics.fmean(native_logs)
    critical = module.student_quantile(0.975, degrees)
    radius = critical * math.sqrt(variance)
    lower, upper = math.exp(mean - radius), math.exp(mean + radius)
    native_ms = [float(row["elapsed_ms"]) for row in native]
    route_ms = [1000 * float(row["total_s"]) for row in route]
    return {
        "native_driver_median_ms": statistics.median(native_ms),
        "polyasm_route_median_ms": statistics.median(route_ms),
        "polyasm_over_native_geometric_ratio": math.exp(mean),
        "confidence_95_ratio": [lower, upper],
        "native_speed_target_upper_ratio": 1 + MARGIN,
        "native_speed_target_met_at_95_ci": upper <= 1 + MARGIN,
        "method": "independent log-latency Welch t; Bartlett HAC lag 5 variance floor",
        "degrees_of_freedom": degrees,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-csv", required=True, type=Path)
    parser.add_argument("--polyasm-csv", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    module = benchmark_module()
    dual_report = module.analyze(args.polyasm_csv)
    if dual_report["native_semantics_audited"] is not True:
        raise ValueError("each PolyASM response requires a saved native semantic match")
    native_all, native = native_driver_samples(args.native_csv)
    custom = rows(args.polyasm_csv)
    native_requests = {row["request_sha256"] for row in native_all}
    custom_requests = {row["request_sha256"] for row in custom}
    if len(native_requests) != 1 or custom_requests != native_requests:
        raise ValueError("native and PolyASM HTTP request bytes differ")
    comparisons = {
        route: compare(native, route_samples(custom, route), module)
        for route in ("direct", "driver")
    }
    result = {
        "model": dual_report["model"],
        "request_sha256": next(iter(native_requests)),
        "native_csv_sha256": digest(args.native_csv),
        "polyasm_csv_sha256": digest(args.polyasm_csv),
        "warmups_per_route": WARMUPS,
        "measured_requests_per_route": SAMPLES,
        "independent_run_time_order_confounded": True,
        "comparisons": comparisons,
        "both_polyasm_routes_meet_native_speed_target_at_95_ci": all(
            entry["native_speed_target_met_at_95_ci"]
            for entry in comparisons.values()
        ),
        "direct_and_driver_equivalent_at_95_ci":
            dual_report["paired_aot_routes_equivalent_at_95_ci"],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
