#!/usr/bin/env python3
"""Record 105 paired Qwen Chat SSE requests and 95% confidence intervals."""

import argparse
import csv
import hashlib
import http.client
import json
import sys
import time
from pathlib import Path


PAIR_COUNT = 105
DISCARD_FIRST = 5
MODEL = "furiosa-ai/Qwen2.5-0.5B-Instruct"


def capture(host, port, path, request):
    payload = json.dumps(request, separators=(",", ":")).encode()
    connection = http.client.HTTPConnection(host, port, timeout=1200)
    started = time.perf_counter_ns()
    connection.request("POST", path, body=payload, headers={"Content-Type": "application/json"})
    response = connection.getresponse()
    headers_ms = (time.perf_counter_ns() - started) / 1_000_000
    events = []
    while True:
        line = response.readline()
        if not line:
            break
        if not line.startswith(b"data:"):
            continue
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
        data = line[5:].strip().decode("utf-8", errors="replace")
        if data == "[DONE]":
            events.append({"elapsed_ms": elapsed_ms, "done": True})
            break
        event = json.loads(data)
        events.append({"elapsed_ms": elapsed_ms, "event": event})
    completed_ms = (time.perf_counter_ns() - started) / 1_000_000
    connection.close()
    token_times = []
    generated_ids = []
    content_times = []
    output_content = []
    prompt_ids = None
    finish_reasons = []
    for event in events:
        if "event" not in event:
            continue
        chunk = event["event"]
        choices = chunk.get("choices") or []
        if not choices:
            continue
        choice = choices[0]
        if choice.get("finish_reason") is not None:
            finish_reasons.append(choice["finish_reason"])
        prompt_ids = prompt_ids or chunk.get("prompt_token_ids") or choice.get("prompt_token_ids")
        delta = choice.get("delta") or {}
        if isinstance(delta.get("content"), str):
            output_content.append(delta["content"])
            if delta["content"]:
                content_times.append(event["elapsed_ms"])
        token_ids = choice.get("token_ids")
        if isinstance(token_ids, list) and token_ids:
            token_times.extend([event["elapsed_ms"]] * len(token_ids))
            generated_ids.extend(token_ids)
        elif "token_ids" not in choice and delta and "role" not in delta and choice.get("finish_reason") is None:
            # Gateway Chunk maps one generated token to each post-role delta.
            token_times.append(event["elapsed_ms"])
    first_token = token_times[0] if token_times else None
    last_token = token_times[-1] if token_times else None
    return {
        "status": response.status,
        "done_received": bool(events and events[-1].get("done")),
        "headers_ms": headers_ms,
        "first_event_ms": next((event["elapsed_ms"] for event in events if "event" in event), None),
        "ttft_ms": first_token,
        "last_token_ms": last_token,
        "tpot_ms": ((last_token - first_token) / (len(token_times) - 1)) if len(token_times) > 1 else None,
        "first_content_ms": content_times[0] if content_times else None,
        "completed_ms": completed_ms,
        "data_event_count": sum("event" in event for event in events),
        "token_event_count": len(token_times),
        "token_timestamps_ms": token_times,
        "data_event_timestamps_ms": [event["elapsed_ms"] for event in events if "event" in event],
        "generated_ids": generated_ids,
        "prompt_ids": prompt_ids,
        "output_content": "".join(output_content),
        "finish_reasons": finish_reasons,
        "events": events,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--statistics", type=Path, required=True)
    parser.add_argument("--max-tokens", type=int)
    parser.add_argument("--gateway-port", type=int, default=18049)
    parser.add_argument("--driver-port", type=int, default=18082)
    args = parser.parse_args()
    sys.path.insert(0, str(args.statistics.parent))
    from paired_statistics import paired_latency_statistics
    body = json.loads(args.request.read_text())
    if body.get("model") != MODEL or not isinstance(body.get("messages"), list):
        parser.error("Qwen Chat request with messages required")
    body["stream"] = True
    body["max_tokens"] = args.max_tokens or body.get("max_tokens", 64)
    if not isinstance(body["max_tokens"], int) or not 2 <= body["max_tokens"] <= 4096:
        parser.error("SSE timing needs a generation limit between 2 and 4096")
    body["return_token_ids"] = True
    body["temperature"] = 0
    args.output.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(body, separators=(",", ":")) + "\n").encode()
    (args.output / "request.json").write_bytes(encoded)
    request_sha256 = hashlib.sha256(encoded).hexdigest()
    routes = {
        "gateway": ("127.0.0.1", args.gateway_port, "/v1/chat/completions"),
        "driver": ("127.0.0.1", args.driver_port, "/v1/chat/completions"),
    }
    fields = [
        "pair", "route", "first_route", "discarded_warmup", "request_sha256",
        "http_code", "done_received", "headers_ms", "first_event_ms", "ttft_ms", "tpot_ms",
        "last_token_ms", "first_content_ms", "completed_ms", "data_event_count",
        "token_event_count", "token_timestamps_ms_json", "data_event_timestamps_ms_json",
        "prompt_ids_equal", "generated_ids_equal", "output_content_equal",
        "finish_reasons_equal",
    ]
    pairs = []
    with (args.output / "experiment_rows.csv").open("w", newline="") as output_csv:
        writer = csv.DictWriter(output_csv, fieldnames=fields)
        writer.writeheader()
        for index in range(1, PAIR_COUNT + 1):
            order = ("gateway", "driver") if index % 2 else ("driver", "gateway")
            measured = {}
            for name in order:
                result = capture(*routes[name], body)
                if (result["status"] != 200 or not result["done_received"]
                        or result["ttft_ms"] is None or result["tpot_ms"] is None
                        or len(result["finish_reasons"]) != 1):
                    raise RuntimeError(f"{name} SSE status or token timing incomplete at pair {index}")
                measured[name] = result
                (args.output / f"pair-{index:03d}-{name}-events.json").write_text(
                    json.dumps(result, separators=(",", ":")) + "\n"
                )
            equality = {
                "prompt_ids_equal": measured["gateway"]["prompt_ids"] == measured["driver"]["prompt_ids"],
                "generated_ids_equal": measured["gateway"]["generated_ids"] == measured["driver"]["generated_ids"],
                "output_content_equal": measured["gateway"]["output_content"] == measured["driver"]["output_content"],
                "finish_reasons_equal": measured["gateway"]["finish_reasons"] == measured["driver"]["finish_reasons"],
            }
            pairs.append({
                "pair": index,
                "first_route": order[0],
                **equality,
                "gateway": {key: value for key, value in measured["gateway"].items() if key not in ("events", "prompt_ids", "generated_ids")},
                "driver": {key: value for key, value in measured["driver"].items() if key not in ("events", "prompt_ids", "generated_ids")},
            })
            for name in order:
                result = measured[name]
                writer.writerow({
                    "pair": index,
                    "route": name,
                    "first_route": order[0],
                    "discarded_warmup": index <= DISCARD_FIRST,
                    "request_sha256": request_sha256,
                    "http_code": result["status"],
                    "done_received": result["done_received"],
                    **{key: result[key] for key in (
                        "headers_ms", "first_event_ms", "ttft_ms", "tpot_ms",
                        "last_token_ms", "first_content_ms", "completed_ms",
                        "data_event_count", "token_event_count",
                    )},
                    "token_timestamps_ms_json": json.dumps(result["token_timestamps_ms"], separators=(",", ":")),
                    "data_event_timestamps_ms_json": json.dumps(result["data_event_timestamps_ms"], separators=(",", ":")),
                    **equality,
                })
            output_csv.flush()
            if index % 10 == 0 or index == PAIR_COUNT:
                print(f"paired Chat SSE requests {index}/{PAIR_COUNT}", flush=True)
    with (args.output / "experiment_rows.csv").open(newline="") as input_csv:
        rows = list(csv.DictReader(input_csv))
    if len(rows) != 2 * PAIR_COUNT:
        raise RuntimeError(f"expected {2 * PAIR_COUNT} recorded calls, got {len(rows)}")
    by_pair = {}
    for row in rows:
        by_pair.setdefault(int(row["pair"]), {})[row["route"]] = row
    parity_fields = (
        "prompt_ids_equal", "generated_ids_equal",
        "output_content_equal", "finish_reasons_equal",
    )
    recorded_pairs = []
    for index in range(1, PAIR_COUNT + 1):
        routes = by_pair.get(index, {})
        if set(routes) != {"gateway", "driver"}:
            raise RuntimeError(f"Qwen SSE pair {index} does not contain both routes")
        if any(row["discarded_warmup"] != str(index <= DISCARD_FIRST)
               for row in routes.values()):
            raise RuntimeError(f"Qwen SSE pair {index} has incorrect warmup flag")
        gateway, driver = routes["gateway"], routes["driver"]
        if any(gateway[key] != driver[key] for key in parity_fields):
            raise RuntimeError(f"Qwen SSE pair {index} has inconsistent parity records")
        recorded_pairs.append({
            "gateway": {metric: float(gateway[metric]) for metric in ("ttft_ms", "tpot_ms", "completed_ms")},
            "driver": {metric: float(driver[metric]) for metric in ("ttft_ms", "tpot_ms", "completed_ms")},
            **{key: gateway[key] == "True" for key in parity_fields},
        })
    analyzed = recorded_pairs[DISCARD_FIRST:]
    statistics_by_metric = {}
    for metric in ("ttft_ms", "tpot_ms", "completed_ms"):
        statistics_by_metric[metric] = paired_latency_statistics(
            [pair["gateway"][metric] for pair in analyzed],
            [pair["driver"][metric] for pair in analyzed],
        )
    summary = {
        "request": body,
        "request_sha256": request_sha256,
        "pair_count": len(pairs),
        "discard_first_pairs": DISCARD_FIRST,
        "analyzed_pair_count": len(analyzed),
        "statistics_source": "experiment_rows.csv; paired rows 6 through 105",
        "token_event_mapping": (
            "each choice.token_ids item is one token event; "
            "post-role pre-finish deltas supply a fallback for earlier gateway builds"
        ),
        "tpot_definition": "(last token-event arrival - first token-event arrival) / (token_event_count - 1)",
        "all_prompt_ids_equal": all(pair["prompt_ids_equal"] for pair in analyzed),
        "all_generated_ids_equal": all(pair["generated_ids_equal"] for pair in analyzed),
        "all_output_content_equal": all(pair["output_content_equal"] for pair in analyzed),
        "all_finish_reasons_equal": all(pair["finish_reasons_equal"] for pair in analyzed),
        "statistics": statistics_by_metric,
        "pairs": pairs,
    }
    summary["performance_decision_95"] = {
        metric: (
            "gateway_superior" if stats["gateway_to_driver_ratio_ci95"][1] < 1.0
            else "equivalent_within_5_percent" if stats["ci95_fully_within_equivalence_margin"]
            else "undetermined_or_slower"
        )
        for metric, stats in statistics_by_metric.items()
    }
    summary["all_parity_equal"] = all(
        summary[name] for name in (
            "all_prompt_ids_equal", "all_generated_ids_equal",
            "all_output_content_equal", "all_finish_reasons_equal",
        )
    )
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({key: value for key, value in summary.items() if key not in ("request", "pairs")}), flush=True)


if __name__ == "__main__":
    main()
