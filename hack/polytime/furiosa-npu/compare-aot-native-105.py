#!/usr/bin/env python3
"""Compare 105 recorded AOT trials with an existing 105-trial native run.

The native measurements are read only. Both routes must use the exact same
request bytes, and the AOT route must keep PE images and weights resident
through all one hundred measured requests.
"""

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import runpy
import statistics


STATS = runpy.run_path(str(Path(__file__).with_name("bench-dual-npu-equivalence.py")))
WARMUPS = 5
SAMPLES = 100
FIELDS = (
    "phase", "trial", "route", "request_sha256", "latency_s",
    "http_code", "prompt_tokens", "completion_tokens", "semantic_sha256",
    "source_csv", "response_path", "polyasm_sha256", "host_sha256",
    "resident_pe_count", "resident_weight_bytes", "pe_compile_delta",
    "pe_load_delta", "task_image_misses_delta", "weight_upload_bytes_delta",
    "weight_cache_misses_delta",
)


def rows(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def response(path: Path, fallback: Path | None) -> dict:
    selected = path if path.is_file() else fallback / path.name if fallback else path
    return json.loads(selected.read_text(encoding="utf-8"))


def semantic_sha256(answer: dict) -> str:
    choice = answer["choices"][0]
    message = choice["message"]
    usage = answer["usage"]
    value = {
        "model": answer["model"],
        "role": message["role"],
        "content": message["content"],
        "finish_reason": choice["finish_reason"],
        "token_ids": choice["token_ids"],
        "prompt_token_ids": answer["prompt_token_ids"],
        "prompt_tokens": usage["prompt_tokens"],
        "completion_tokens": usage["completion_tokens"],
    }
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":")
    ).encode()).hexdigest()


def summarize(args) -> tuple[dict, list[dict]]:
    aot = [row for row in rows(args.aot_csv) if row["route"] == "direct"]
    native = [row for row in rows(args.native_csv) if row["route"] == "driver"]
    if len(aot) != WARMUPS + SAMPLES or len(native) != WARMUPS + SAMPLES:
        raise ValueError("each route requires five warmups and one hundred measured trials")
    aot_by_trial = {
        (row["phase"], int(row["pair"])): row for row in aot
    }
    native_by_trial = {int(row["pair"]): row for row in native}
    if len(aot_by_trial) != WARMUPS + SAMPLES or len(native_by_trial) != WARMUPS + SAMPLES:
        raise ValueError("trial identifiers must be unique")
    request_hash = hashlib.sha256(args.request_file.read_bytes()).hexdigest()
    if len({row["polyasm_sha256"] for row in aot}) != 1 \
            or len({row["host_sha256"] for row in aot}) != 1:
        raise ValueError("AOT image and host identity must be stable")
    records = []
    for phase, count in (("warmup", WARMUPS), ("sample", SAMPLES)):
        for trial in range(1, count + 1):
            direct = aot_by_trial[(phase, trial)]
            old_pair = trial if phase == "warmup" else trial + WARMUPS
            driver = native_by_trial[old_pair]
            if (driver["discarded_warmup"] == "True") != (phase == "warmup"):
                raise ValueError("saved native warmup labels differ")
            if direct["request_sha256"] != driver["request_sha256"] \
                    or direct["request_sha256"] != request_hash:
                raise ValueError(f"request bytes differ at {phase} {trial}")
            if int(direct["curl_exit"]) != 0 \
                    or int(direct["http_code"]) != 200 \
                    or int(driver["http_code"]) != 200:
                raise ValueError(f"HTTP status differs at {phase} {trial}")
            direct_answer = response(Path(direct["response_path"]), args.aot_responses)
            driver_path = args.native_responses / f"pair-{old_pair:03d}-driver.json"
            driver_answer = response(driver_path, None)
            direct_semantic = semantic_sha256(direct_answer)
            driver_semantic = semantic_sha256(driver_answer)
            if direct_semantic != driver_semantic:
                raise ValueError(f"model output differs at {phase} {trial}")
            for route, item, answer, semantic, latency, path, source in (
                ("direct", direct, direct_answer, direct_semantic,
                 float(direct["total_s"]), direct["response_path"], args.aot_csv),
                ("native_driver", driver, driver_answer, driver_semantic,
                 float(driver["elapsed_ms"]) / 1000.0, driver_path, args.native_csv),
            ):
                usage = answer.get("usage", {})
                records.append({
                    "phase": phase, "trial": trial, "route": route,
                    "request_sha256": direct["request_sha256"],
                    "latency_s": latency, "http_code": 200,
                    "prompt_tokens": usage.get("prompt_tokens", ""),
                    "completion_tokens": usage.get("completion_tokens", ""),
                    "semantic_sha256": semantic, "source_csv": str(source),
                    "response_path": str(path),
                    "polyasm_sha256": direct["polyasm_sha256"] if route == "direct" else "",
                    "host_sha256": direct["host_sha256"] if route == "direct" else "",
                    "resident_pe_count": direct.get("pe_resident_count", "") if route == "direct" else "",
                    "resident_weight_bytes": direct.get("resident_weight_bytes", "") if route == "direct" else "",
                    "pe_compile_delta": direct.get("pe_compile_delta", "") if route == "direct" else "",
                    "pe_load_delta": direct.get("pe_load_delta", "") if route == "direct" else "",
                    "task_image_misses_delta": direct.get("task_image_misses_delta", "") if route == "direct" else "",
                    "weight_upload_bytes_delta": direct.get("weight_upload_bytes_delta", "") if route == "direct" else "",
                    "weight_cache_misses_delta": direct.get("weight_cache_misses_delta", "") if route == "direct" else "",
                })
            if any(records[-index]["prompt_tokens"] != records[-1]["prompt_tokens"]
                   or records[-index]["completion_tokens"] != records[-1]["completion_tokens"]
                   for index in (1, 2)):
                raise ValueError(f"token counts differ at {phase} {trial}")
    measured = [row for row in records if row["phase"] == "sample"]
    direct_rows = [row for row in measured if row["route"] == "direct"]
    native_rows = [row for row in measured if row["route"] == "native_driver"]
    resident = ("resident_pe_count", "resident_weight_bytes")
    warm_direct = [row for row in records if row["phase"] == "warmup"
                   and row["route"] == "direct"][-1]
    warm_state = tuple(int(warm_direct[field]) for field in resident)
    if min(warm_state) <= 0 or any(
        tuple(int(row[field]) for field in resident) != warm_state
        or any(int(row[field]) != 0 for field in (
            "pe_compile_delta", "pe_load_delta", "task_image_misses_delta",
            "weight_upload_bytes_delta", "weight_cache_misses_delta",
        ))
        for row in direct_rows
    ):
        raise ValueError("AOT PE and model weights must remain resident after warmup")
    direct_log = [math.log(float(row["latency_s"])) for row in direct_rows]
    native_log = [math.log(float(row["latency_s"])) for row in native_rows]
    direct_classic, direct_hac = STATS["mean_variance_hac"](direct_log)
    native_classic, native_hac = STATS["mean_variance_hac"](native_log)
    direct_variance = max(direct_classic, direct_hac)
    native_variance = max(native_classic, native_hac)
    se = math.sqrt(direct_variance + native_variance)
    denominator = (direct_variance ** 2 + native_variance ** 2) / (SAMPLES - 1)
    df = ((direct_variance + native_variance) ** 2 / denominator
          if denominator else float(2 * SAMPLES - 2))
    mean = statistics.fmean(direct_log) - statistics.fmean(native_log)
    critical = STATS["student_quantile"](0.975, df)
    lower, upper = (math.exp(mean - critical * se), math.exp(mean + critical * se))
    bound_low, bound_high = 0.95, 1.05
    p_lower = 1.0 - STATS["student_cdf"](
        (mean - math.log(bound_low)) / se, df) if se else float(mean <= math.log(bound_low))
    p_upper = STATS["student_cdf"](
        (mean - math.log(bound_high)) / se, df) if se else float(mean >= math.log(bound_high))
    equivalent = lower >= bound_low and upper <= bound_high
    return {
        "request_sha256": request_hash,
        "polyasm_sha256": aot[0]["polyasm_sha256"],
        "host_sha256": aot[0]["host_sha256"],
        "warmups_per_route": WARMUPS, "measured_per_route": SAMPLES,
        "source_aot_csv": str(args.aot_csv), "source_native_csv": str(args.native_csv),
        "model_output_equal_all_105": True,
        "aot_pe_and_weights_resident_after_warmup": True,
        "method": "independent log-latency Welch t with Bartlett HAC lag 5 standard-error floor; 95% CI; separate run times",
        "direct_mean_s": statistics.fmean(float(row["latency_s"]) for row in direct_rows),
        "native_mean_s": statistics.fmean(float(row["latency_s"]) for row in native_rows),
        "direct_median_s": statistics.median(float(row["latency_s"]) for row in direct_rows),
        "native_median_s": statistics.median(float(row["latency_s"]) for row in native_rows),
        "ratio_direct_over_native": math.exp(mean),
        "confidence_95_ratio": [lower, upper],
        "equivalence_bounds": [bound_low, bound_high],
        "tost_p_value": max(p_lower, p_upper),
        "equivalent_at_95_ci": equivalent,
        "verdict": "equivalent" if equivalent else (
            "direct_significantly_slower" if lower > bound_high else
            "direct_significantly_faster" if upper < bound_low else "inconclusive"
        ),
    }, records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aot-csv", type=Path, required=True)
    parser.add_argument("--native-csv", type=Path, required=True)
    parser.add_argument("--native-responses", type=Path, required=True)
    parser.add_argument("--request-file", type=Path, required=True)
    parser.add_argument("--aot-responses", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result, records = summarize(args)
    args.output.mkdir(parents=True, exist_ok=False)
    with (args.output / "experiment_rows.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(records)
    (args.output / "comparison.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
