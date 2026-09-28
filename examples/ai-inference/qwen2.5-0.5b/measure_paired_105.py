#!/usr/bin/env python3
"""Record 105 interleaved Qwen AOT NPU and own-driver Chat pairs."""

import argparse
import csv
import hashlib
import json
import re
import sys
import time
import urllib.request
from pathlib import Path


PAIR_COUNT = 105
DISCARD_FIRST = 5
BEGIN = re.compile(r"RNGD Qwen request begin call=(\d+) capture=(\{[^\r\n]+\})")
END = re.compile(
    r"RNGD Qwen request end call=(\d+) backend_elapsed_ms=([0-9.]+) "
    r"produced=(\d+) stopped=(true|false) token_ids=(\[[0-9, ]*\])"
)


def request_once(url, body):
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.perf_counter_ns()
    with urllib.request.urlopen(request, timeout=300) as response:
        status = response.status
        payload = response.read()
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    if status != 200:
        raise RuntimeError(f"HTTP {status} from {url}")
    return json.loads(payload), elapsed_ms


def gateway_log_record(path, offset):
    deadline = time.monotonic() + 2
    while True:
        with path.open("rb") as source:
            source.seek(0, 2)
            if source.tell() < offset:
                raise RuntimeError("Qwen gateway serial log shrank")
            source.seek(offset)
            appended = source.read().decode("utf-8", errors="replace")
        begins = list(BEGIN.finditer(appended))
        ends = list(END.finditer(appended))
        if len(begins) == len(ends) == 1 and begins[0].group(1) == ends[0].group(1):
            break
        if len(begins) > 1 or len(ends) > 1:
            raise RuntimeError("multiple Qwen gateway requests entered the serial log")
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Qwen gateway call log incomplete: begins={len(begins)} ends={len(ends)}")
        time.sleep(0.01)
    return {
        "call": int(ends[0].group(1)),
        "prompt_ids": json.loads(begins[0].group(2))["prompt_ids"],
        "generated_ids": json.loads(ends[0].group(5)),
        "backend_elapsed_ms": float(ends[0].group(2)),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", default="http://127.0.0.1:18049/v1/chat/completions")
    parser.add_argument("--driver", default="http://127.0.0.1:18082/v1/chat/completions")
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--statistics", type=Path, required=True)
    parser.add_argument("--gateway-log", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.statistics.parent))
    from paired_statistics import paired_latency_statistics

    body = json.loads(args.request.read_text())
    if body.get("model") != "furiosa-ai/Qwen2.5-0.5B-Instruct" \
            or not isinstance(body.get("max_tokens"), int) \
            or not 1 <= body["max_tokens"] <= 4096 \
            or body.get("return_token_ids") is not True \
            or body.get("temperature") != 0:
        parser.error("Qwen Chat request with a served generation limit required")
    encoded = (json.dumps(body, separators=(",", ":")) + "\n").encode()
    request_sha256 = hashlib.sha256(encoded).hexdigest()
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "request.json").write_bytes(encoded)
    fields = [
        "pair", "route", "first_route", "discarded_warmup", "request_sha256",
        "http_code", "elapsed_ms", "gateway_backend_elapsed_ms",
        "gateway_outer_elapsed_ms", "gateway_call", "prompt_ids_equal",
        "generated_ids_equal", "content_equal", "finish_equal",
        "model_equal", "prompt_token_count_equal", "completion_token_count_equal",
    ]
    equality_fields = (
        "prompt_ids_equal", "generated_ids_equal", "content_equal",
        "finish_equal", "model_equal", "prompt_token_count_equal",
        "completion_token_count_equal",
    )
    pairs = []
    with (args.output / "experiment_rows.csv").open("w", newline="") as output_csv:
        writer = csv.DictWriter(output_csv, fieldnames=fields)
        writer.writeheader()
        for index in range(1, PAIR_COUNT + 1):
            order = ("gateway", "driver") if index % 2 else ("driver", "gateway")
            measured = {}
            for route in order:
                url = args.gateway if route == "gateway" else args.driver
                offset = args.gateway_log.stat().st_size if route == "gateway" else 0
                response, elapsed_ms = request_once(url, encoded)
                measured[route] = {"response": response, "elapsed_ms": elapsed_ms}
                if route == "gateway":
                    measured[route]["backend"] = gateway_log_record(args.gateway_log, offset)
                (args.output / f"pair-{index:03d}-{route}.json").write_text(
                    json.dumps(response, separators=(",", ":")) + "\n"
                )
            gateway = measured["gateway"]["response"]
            driver = measured["driver"]["response"]
            backend = measured["gateway"]["backend"]
            (args.output / f"pair-{index:03d}-gateway-backend.json").write_text(
                json.dumps(backend, separators=(",", ":")) + "\n"
            )
            equality = {
                "prompt_ids_equal": backend["prompt_ids"] == driver["prompt_token_ids"],
                "generated_ids_equal": backend["generated_ids"] == driver["choices"][0]["token_ids"],
                "content_equal": gateway["choices"][0]["message"]["content"] == driver["choices"][0]["message"]["content"],
                "finish_equal": gateway["choices"][0]["finish_reason"] == driver["choices"][0]["finish_reason"],
                "model_equal": gateway["model"] == driver["model"] == body["model"],
                "prompt_token_count_equal": gateway["usage"]["prompt_tokens"] == driver["usage"]["prompt_tokens"],
                "completion_token_count_equal": gateway["usage"]["completion_tokens"] == driver["usage"]["completion_tokens"],
            }
            pair = {
                "pair": index,
                "first_route": order[0],
                "gateway_elapsed_ms": measured["gateway"]["elapsed_ms"],
                "driver_elapsed_ms": measured["driver"]["elapsed_ms"],
                "gateway_backend_elapsed_ms": backend["backend_elapsed_ms"],
                "gateway_outer_elapsed_ms": measured["gateway"]["elapsed_ms"] - backend["backend_elapsed_ms"],
                "gateway_call": backend["call"],
                **equality,
            }
            pairs.append(pair)
            for route in order:
                writer.writerow({
                    "pair": index,
                    "route": route,
                    "first_route": order[0],
                    "discarded_warmup": index <= DISCARD_FIRST,
                    "request_sha256": request_sha256,
                    "http_code": 200,
                    "elapsed_ms": measured[route]["elapsed_ms"],
                    "gateway_backend_elapsed_ms": pair["gateway_backend_elapsed_ms"] if route == "gateway" else "",
                    "gateway_outer_elapsed_ms": pair["gateway_outer_elapsed_ms"] if route == "gateway" else "",
                    "gateway_call": pair["gateway_call"] if route == "gateway" else "",
                    **equality,
                })
            output_csv.flush()
            if index % 10 == 0 or index == PAIR_COUNT:
                print(f"paired Qwen Chat requests {index}/{PAIR_COUNT}", flush=True)

    with (args.output / "experiment_rows.csv").open(newline="") as input_csv:
        rows = list(csv.DictReader(input_csv))
    if len(rows) != 2 * PAIR_COUNT:
        raise RuntimeError(f"expected {2 * PAIR_COUNT} recorded calls, got {len(rows)}")
    by_pair = {}
    for row in rows:
        by_pair.setdefault(int(row["pair"]), {})[row["route"]] = row
    recorded_pairs = []
    for index in range(1, PAIR_COUNT + 1):
        routes = by_pair.get(index, {})
        if set(routes) != {"gateway", "driver"}:
            raise RuntimeError(f"Qwen pair {index} does not contain both routes")
        if any(row["discarded_warmup"] != str(index <= DISCARD_FIRST)
               for row in routes.values()):
            raise RuntimeError(f"Qwen pair {index} has incorrect warmup flag")
        gateway, driver = routes["gateway"], routes["driver"]
        if any(gateway[key] != driver[key] for key in equality_fields):
            raise RuntimeError(f"Qwen pair {index} has inconsistent parity records")
        recorded_pairs.append({
            "gateway_elapsed_ms": float(gateway["elapsed_ms"]),
            "driver_elapsed_ms": float(driver["elapsed_ms"]),
            **{key: gateway[key] == "True" for key in equality_fields},
        })
    analyzed = recorded_pairs[DISCARD_FIRST:]
    latency_analysis = paired_latency_statistics(
        [pair["gateway_elapsed_ms"] for pair in analyzed],
        [pair["driver_elapsed_ms"] for pair in analyzed],
    )
    ratio_ci95 = latency_analysis["gateway_to_driver_ratio_ci95"]
    performance_decision_95 = (
        "gateway_superior" if ratio_ci95[1] < 1.0
        else "equivalent_within_5_percent" if latency_analysis["ci95_fully_within_equivalence_margin"]
        else "undetermined_or_slower"
    )
    summary = {
        "request": body,
        "request_sha256": request_sha256,
        "pair_count": len(pairs),
        "discard_first_pairs": DISCARD_FIRST,
        "analyzed_pair_count": len(analyzed),
        "statistics_source": "experiment_rows.csv; paired rows 6 through 105",
        "order": "gateway/driver for odd pairs, driver/gateway for even pairs",
        "all_content_equal": all(pair["content_equal"] for pair in analyzed),
        "all_prompt_ids_equal": all(pair["prompt_ids_equal"] for pair in analyzed),
        "all_generated_ids_equal": all(pair["generated_ids_equal"] for pair in analyzed),
        "all_finish_equal": all(pair["finish_equal"] for pair in analyzed),
        "all_model_equal": all(pair["model_equal"] for pair in analyzed),
        "all_prompt_token_count_equal": all(pair["prompt_token_count_equal"] for pair in analyzed),
        "all_completion_token_count_equal": all(pair["completion_token_count_equal"] for pair in analyzed),
        "latency_analysis": latency_analysis,
        "performance_decision_95": performance_decision_95,
        "all_parity_equal": all(
            all(pair[key] for key in equality_fields) for pair in analyzed
        ),
        "pairs": pairs,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({key: value for key, value in summary.items() if key not in ("request", "pairs")}), flush=True)


if __name__ == "__main__":
    main()
