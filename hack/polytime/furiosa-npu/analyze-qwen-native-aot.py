#!/usr/bin/env python3
"""Compare saved native Qwen serving with the same-request AOT route blocks."""

import argparse
import csv
import hashlib
import importlib.util
import json
import math
import statistics
from pathlib import Path


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def csv_rows(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def analyze(args) -> dict:
    core_path = Path(__file__).with_name("bench-dual-npu-equivalence.py")
    spec = importlib.util.spec_from_file_location("dual_npu_bench", core_path)
    core = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(core)
    request_sha = sha256(args.request)
    native = csv_rows(args.native_csv)
    aot = csv_rows(args.aot_csv)
    native_rows = sorted(
        (row for row in native if row["route"] == "driver"
         and row["discarded_warmup"] == "False"),
        key=lambda row: int(row["pair"]),
    )
    if len(native_rows) != 100 or [int(row["pair"]) for row in native_rows] != list(range(6, 106)):
        raise ValueError("saved native CSV requires measured pairs 6 through 105")
    if any(row["request_sha256"] != request_sha or row["http_code"] != "200"
           for row in native_rows):
        raise ValueError("saved native measured requests require the same SHA and HTTP 200")
    native_answers = []
    for row in native_rows:
        path = args.native_response_dir / f"pair-{int(row['pair']):03d}-driver.json"
        answer = json.loads(path.read_text(encoding="utf-8"))
        usage = answer["usage"]
        if usage["prompt_tokens"] != 48 or usage["completion_tokens"] != 1 \
                or usage["prompt_tokens_details"]["cached_tokens"] != 0 \
                or answer["choices"][0]["token_ids"] != [16]:
            raise ValueError(f"saved native request semantics differ: {path}")
        native_answers.append(answer)
    reference = core.native_semantic_projection(native_answers[0])
    if any(core.native_semantic_projection(answer) != reference for answer in native_answers):
        raise ValueError("saved native measured responses differ")
    image_hashes = {row["polyasm_sha256"] for row in aot}
    host_hashes = {row["host_sha256"] for row in aot}
    if image_hashes != {args.no_prefix_image_sha} or len(host_hashes) != 1:
        raise ValueError("AOT routes require one identical no-prefix image and host")
    aot_by_route = {}
    for route in ("direct", "driver"):
        rows = sorted((row for row in aot if row["route"] == route and row["phase"] == "sample"),
                      key=lambda row: int(row["pair"]))
        if len(rows) != 100 or [int(row["pair"]) for row in rows] != list(range(1, 101)):
            raise ValueError(f"AOT {route} requires measured samples 1 through 100")
        for row in rows:
            if row["request_sha256"] != request_sha or row["http_code"] != "200" \
                    or row["curl_exit"] != "0" or row.get("native_semantic_match") != "1" \
                    or int(row["prompt_tokens"]) != 48 \
                    or int(row["completion_tokens"]) != 1 \
                    or row.get("cached_tokens") not in ("", "0", None):
                raise ValueError(f"AOT {route} response or request differs at sample {row['pair']}")
        aot_by_route[route] = rows
    native_ms = [float(row["elapsed_ms"]) for row in native_rows]
    native_logs = [math.log(value) for value in native_ms]
    native_classical, native_hac = core.mean_variance_hac(native_logs)
    native_variance = max(native_classical, native_hac)
    comparisons = {}
    for route, rows in aot_by_route.items():
        aot_ms = [float(row["total_s"]) * 1000 for row in rows]
        if min(aot_ms) <= 0:
            raise ValueError(f"AOT {route} measured latency must be positive")
        logs = [math.log(value) for value in aot_ms]
        classical, hac = core.mean_variance_hac(logs)
        variance = max(classical, hac)
        standard_error = math.sqrt(variance + native_variance)
        denominator = (variance * variance + native_variance * native_variance) / 99
        degrees = ((variance + native_variance) ** 2 / denominator
                   if denominator else 198.0)
        mean_log_ratio = statistics.fmean(logs) - statistics.fmean(native_logs)
        radius = core.student_quantile(0.975, degrees) * standard_error
        lower, upper = math.exp(mean_log_ratio - radius), math.exp(mean_log_ratio + radius)
        comparisons[route] = {
            "aot_mean_ms": statistics.fmean(aot_ms),
            "aot_median_ms": statistics.median(aot_ms),
            "native_mean_ms": statistics.fmean(native_ms),
            "native_median_ms": statistics.median(native_ms),
            "aot_to_native_geometric_ratio": math.exp(mean_log_ratio),
            "aot_to_native_ratio_hac_welch_ci95": [lower, upper],
            "welch_degrees_of_freedom": degrees,
            "equivalent_within_5_percent_at_95_ci": 0.95 <= lower and upper <= 1.05,
        }
    return {
        "request_sha256": request_sha,
        "aot_polyasm_sha256": args.no_prefix_image_sha,
        "aot_host_sha256": next(iter(host_hashes)),
        "saved_native_request_count": 100,
        "aot_measured_count_per_route": 100,
        "saved_native_cached_tokens": 0,
        "saved_native_prompt_tokens": 48,
        "saved_native_generated_ids": [16],
        "aot_native_semantics_match_each_measured_response": True,
        "analysis": "independent Welch log ratio with Bartlett HAC lag 5 and 95% Student interval",
        "comparisons": comparisons,
        "phase_comparison_scope": (
            "AOT direct and own phases use AOT PE telemetry; saved native serving CSV "
            "contains HTTP latency and has no comparable PE phase counters"
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--native-csv", type=Path, required=True)
    parser.add_argument("--native-response-dir", type=Path, required=True)
    parser.add_argument("--aot-csv", type=Path, required=True)
    parser.add_argument("--no-prefix-image-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = analyze(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
