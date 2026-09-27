#!/usr/bin/env python3
"""Measure NPU serving routes with concurrent pairs or sequential route blocks.

Each route receives five loading warmups and one hundred recorded requests.
Every request, including warmups and failures, enters the CSV immediately.
The report uses log latency ratios, serial correlation adjustment and a 95% CI.
"""

import argparse
import concurrent.futures
import csv
import datetime as dt
import hashlib
import json
import math
import re
import statistics
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path


WARMUPS = 5
SAMPLES = 100
MARGIN = 0.05
HAC_LAGS = 5
FIELDS = (
    "run_id", "model", "phase", "pair", "route", "order", "schedule", "timestamp_utc",
    "polyasm_sha256", "host_sha256",
    "url", "request_path", "request_sha256", "curl_exit", "http_code", "total_s", "first_byte_s",
    "prompt_tokens", "completion_tokens", "semantic_sha256", "response_sha256", "response_path",
    "native_semantic_match", "cached_tokens",
    "stderr_path", "pe_compile_count", "pe_load_count", "pe_resident_count", "npu_launch_count",
    "npu_invoke_count", "offload_failures", "pe_state_log_offset", "pe_compile_delta",
    "pe_load_delta", "pe_resident_delta", "npu_launch_delta", "npu_invoke_delta",
    "offload_failure_delta",
    "upload_bytes", "download_bytes", "task_image_hits", "task_image_misses",
    "weight_upload_bytes", "weight_cache_misses", "resident_weight_bytes", "resident_weight_count",
    "upload_bytes_delta", "download_bytes_delta", "task_image_hits_delta", "task_image_misses_delta",
    "weight_upload_bytes_delta", "weight_cache_misses_delta", "resident_weight_bytes_delta",
    "resident_weight_count_delta",
    "upload_us", "launch_us", "download_us", "upload_calls", "download_calls", "pe_digest",
    "upload_us_delta", "launch_us_delta", "download_us_delta",
    "upload_calls_delta", "download_calls_delta",
)
PE_STATE = re.compile(
    rb"RNGD PE cache state compile_count=(\d+) load_count=(\d+) resident_pe_count=(\d+) "
    rb"npu_launch_count=(\d+) npu_invoke_count=(\d+) offload_failures=(\d+)"
)
PE_EXTRA = re.compile(
    rb" upload_bytes=(\d+) download_bytes=(\d+) task_image_hits=(\d+) "
    rb"task_image_misses=(\d+) weight_upload_bytes=(\d+) weight_cache_misses=(\d+) "
    rb"resident_weight_bytes=(\d+) resident_weight_count=(\d+)"
)
PE_TIMES = re.compile(
    rb" upload_us=(\d+) launch_us=(\d+) download_us=(\d+) "
    rb"upload_calls=(\d+) download_calls=(\d+)"
)
PE_DIGEST = re.compile(rb" pe_digest=([0-9a-f]{64})")
EXTRA_FIELDS = (
    "upload_bytes", "download_bytes", "task_image_hits", "task_image_misses",
    "weight_upload_bytes", "weight_cache_misses", "resident_weight_bytes", "resident_weight_count",
)
EXTRA_DELTA_FIELDS = (
    "upload_bytes_delta", "download_bytes_delta", "task_image_hits_delta", "task_image_misses_delta",
    "weight_upload_bytes_delta", "weight_cache_misses_delta", "resident_weight_bytes_delta",
    "resident_weight_count_delta",
)
TIME_FIELDS = ("upload_us", "launch_us", "download_us", "upload_calls", "download_calls")
TIME_DELTA_FIELDS = tuple(f"{field}_delta" for field in TIME_FIELDS)


def parse_pe_suffix(suffix: bytes) -> tuple[int | str | None, ...] | None:
    if not suffix:
        return (None,) * 14
    extra = PE_EXTRA.match(suffix)
    if extra is None:
        return None
    remainder = suffix[extra.end():]
    times = PE_TIMES.match(remainder) if remainder else None
    if remainder and times is None:
        return None
    trailing = remainder[times.end():] if times else b""
    pe_digest = PE_DIGEST.fullmatch(trailing) if trailing else None
    if trailing and pe_digest is None:
        return None
    return (
        *(int(extra.group(index)) for index in range(1, 9)),
        *((int(times.group(index)) for index in range(1, 6))
          if times else (None,) * 5),
        pe_digest.group(1).decode("ascii") if pe_digest else None,
    )


def latest_pe_state(path: Path) -> tuple[int | str | None, ...] | None:
    if not path.exists():
        return None
    with path.open("rb") as source:
        size = source.seek(0, 2)
        start = max(0, size - 65536)
        source.seek(start)
        tail = source.read()
    for match in reversed(list(PE_STATE.finditer(tail))):
        line_end = tail.find(b"\n", match.end())
        if line_end < 0:
            continue
        suffix = tail[match.end():line_end].rstrip(b"\r")
        parsed = parse_pe_suffix(suffix)
        if parsed is None:
            continue
        return (
            *(int(match.group(index)) for index in range(1, 7)),
            start + match.start(),
            *parsed,
        )
    return None


def pe_state_line(line: bytes, offset: int) -> tuple[int | str | None, ...] | None:
    if not line.endswith(b"\n"):
        return None
    match = PE_STATE.match(line)
    if match is None:
        return None
    parsed = parse_pe_suffix(line[match.end():].rstrip(b"\r\n"))
    if parsed is None or any(value is None for value in parsed[:8]):
        return None
    return (
        *(int(match.group(index)) for index in range(1, 7)),
        offset,
        *parsed,
    )


def pe_state_at(path: Path, offset: int) -> tuple[int | str | None, ...]:
    with path.open("rb") as source:
        source.seek(offset)
        line = source.readline()
    state = pe_state_line(line, offset)
    if state is None:
        raise ValueError(f"complete PE telemetry missing at {path}:{offset}")
    return state


def pe_state_before(path: Path, offset: int) -> tuple[int | str | None, ...] | None:
    width = 65536
    with path.open("rb") as source:
        while True:
            start = max(0, offset - width)
            source.seek(start)
            data = source.read(offset - start)
            for match in reversed(list(PE_STATE.finditer(data))):
                if start and match.start() and data[match.start() - 1] != 10:
                    continue
                end = data.find(b"\n", match.end())
                if end < 0:
                    continue
                state = pe_state_line(data[match.start():end + 1], start + match.start())
                if state is not None:
                    return state
            if start == 0:
                return None
            width *= 2


def repair_pe_csv(args) -> None:
    with args.csv.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        fields = reader.fieldnames
        records = list(reader)
    if fields is None or len(records) != 2 * (WARMUPS + SAMPLES):
        raise ValueError("PE repair requires the complete 210-trial CSV")
    repaired = []
    for route, log in (("direct", args.direct_pe_log), ("driver", args.driver_pe_log)):
        route_rows = sorted(
            (row for row in records if row["route"] == route),
            key=lambda row: (row["phase"] != "warmup", int(row["pair"])),
        )
        if len(route_rows) != WARMUPS + SAMPLES:
            raise ValueError(f"PE repair route count: {route}")
        previous = None
        for row in route_rows:
            offset = int(row["pe_state_log_offset"])
            state = pe_state_at(log, offset)
            if previous is None:
                previous = pe_state_before(log, offset)
            delta = tuple(state[index] - previous[index]
                          for index in (*range(6), *range(7, 15))) \
                if previous is not None else tuple(
                    state[index] for index in (*range(6), *range(7, 15))
                )
            all_fields = (
                "pe_compile_count", "pe_load_count", "pe_resident_count",
                "npu_launch_count", "npu_invoke_count", "offload_failures",
            ) + EXTRA_FIELDS
            all_delta_fields = (
                "pe_compile_delta", "pe_load_delta", "pe_resident_delta",
                "npu_launch_delta", "npu_invoke_delta", "offload_failure_delta",
            ) + EXTRA_DELTA_FIELDS
            values = state[:6] + state[7:15]
            for field, value in zip(all_fields + all_delta_fields, values + delta):
                original = row.get(field, "")
                if original not in (None, "") and int(original) != value:
                    raise ValueError(f"recorded PE telemetry differs from log: {route} "
                                     f"{row['phase']} {row['pair']} {field}")
                if original in (None, ""):
                    repaired.append((route, row["phase"], row["pair"], field))
                row[field] = str(value)
            previous = state
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        writer.writerows(records)
    manifest = {
        "source_csv": str(args.csv),
        "source_sha256": file_sha256(args.csv),
        "repaired_csv": str(args.output),
        "repaired_sha256": file_sha256(args.output),
        "direct_pe_log_sha256": file_sha256(args.direct_pe_log),
        "driver_pe_log_sha256": file_sha256(args.driver_pe_log),
        "recovered_field_count": len(repaired),
        "recovered_fields": repaired,
    }
    args.output.with_suffix(".repair.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(manifest, indent=2))


def next_pe_state(args, route: str) -> tuple[tuple[int, ...], tuple[int, ...]] | None:
    log_path = args.direct_pe_log if route == "direct" else args.driver_pe_log
    deadline = time.monotonic() + 10.0
    while True:
        state = latest_pe_state(log_path)
        if state is not None and state[6] > args.previous_pe_offsets[route]:
            previous = args.previous_pe_states[route]
            delta = tuple(state[index] - previous[index] for index in range(6)) \
                if previous else state[:6]
            delta += tuple(
                state[index] - (previous[index] if previous else 0)
                if state[index] is not None and (previous is None or previous[index] is not None)
                else None for index in range(7, 20)
            )
            args.previous_pe_offsets[route] = state[6]
            args.previous_pe_states[route] = state
            return state, delta
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.05)


def request_file(args, phase: str, pair: int, route: str) -> Path:
    return args.request_dir / f"{phase}-{pair:03d}-{route}.json"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def semantic_sha256(answer: dict) -> str:
    choice = answer.get("choices", [{}])[0]
    message = choice.get("message", {})
    value = {
        "model": answer.get("model"),
        "role": message.get("role"),
        "content": message.get("content", choice.get("text")),
        "reasoning": message.get("reasoning"),
        "tool_calls": message.get("tool_calls"),
        "token_ids": choice.get("token_ids"),
        "prompt_token_ids": answer.get("prompt_token_ids"),
        "finish_reason": choice.get("finish_reason"),
    }
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def native_semantic_projection(answer: dict) -> dict:
    """Fields shared by saved native and AOT one-token Chat responses."""
    choices = answer.get("choices") or [{}]
    choice = choices[0]
    message = choice.get("message") or {}
    usage = answer.get("usage") or {}
    return {
        "model": answer.get("model"),
        "role": message.get("role"),
        "content": message.get("content"),
        "finish_reason": choice.get("finish_reason"),
        "token_ids": choice.get("token_ids"),
        "prompt_token_ids": answer.get("prompt_token_ids"),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
    }


def student_beta_fraction(a: float, b: float, x: float) -> float:
    tiny = 1e-300
    c = 1.0
    d = 1.0 - (a + b) * x / (a + 1.0)
    d = 1.0 / (d if abs(d) >= tiny else tiny)
    value = d
    for index in range(1, 1001):
        product = index * (b - index) * x / ((a + 2 * index - 1) * (a + 2 * index))
        d = 1.0 + product * d
        c = 1.0 + product / c
        d = 1.0 / (d if abs(d) >= tiny else tiny)
        c = c if abs(c) >= tiny else tiny
        value *= d * c
        product = -(a + index) * (a + b + index) * x / (
            (a + 2 * index) * (a + 2 * index + 1)
        )
        d = 1.0 + product * d
        c = 1.0 + product / c
        d = 1.0 / (d if abs(d) >= tiny else tiny)
        c = c if abs(c) >= tiny else tiny
        change = d * c
        value *= change
        if abs(change - 1.0) < 3e-14:
            return value
    raise ArithmeticError("Student t beta fraction convergence")


def regularized_beta(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    front = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
        + a * math.log(x) + b * math.log1p(-x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return front * student_beta_fraction(a, b, x) / a
    return 1.0 - front * student_beta_fraction(b, a, 1.0 - x) / b


def student_cdf(value: float, degrees: float) -> float:
    if degrees < 1:
        raise ValueError("Student t degrees of freedom")
    tail = regularized_beta(degrees / 2.0, 0.5, degrees / (degrees + value * value)) / 2.0
    return tail if value < 0.0 else 1.0 - tail


def student_quantile(probability: float, degrees: float) -> float:
    low, high = 0.0, 1.0
    while student_cdf(high, degrees) < probability:
        high *= 2.0
    for _ in range(80):
        middle = (low + high) / 2.0
        if student_cdf(middle, degrees) < probability:
            low = middle
        else:
            high = middle
    return (low + high) / 2.0


def mean_variance_hac(values: list[float]) -> tuple[float, float]:
    """Return classical and Bartlett HAC variances of a trial mean."""
    count = len(values)
    mean = statistics.fmean(values)
    centered = [value - mean for value in values]
    classical = statistics.variance(values) / count
    covariance = sum(value * value for value in centered) / count
    for lag in range(1, min(HAC_LAGS, count - 1) + 1):
        lagged = sum(centered[index] * centered[index - lag]
                     for index in range(lag, count)) / count
        covariance += 2.0 * (1.0 - lag / (HAC_LAGS + 1)) * lagged
    return classical, max(0.0, covariance) / count


def compare_counter_phase(samples: dict, field: str, schedule: str) -> dict:
    direct = [int(samples[pair, "direct"][field]) for pair in range(1, SAMPLES + 1)]
    driver = [int(samples[pair, "driver"][field]) for pair in range(1, SAMPLES + 1)]
    result = {
        "direct_mean_us": statistics.fmean(direct),
        "driver_mean_us": statistics.fmean(driver),
        "direct_median_us": statistics.median(direct),
        "driver_median_us": statistics.median(driver),
    }
    if min(direct + driver) <= 0:
        return {**result, "equivalent_at_95_ci": False,
                "verdict": "nonpositive_phase_duration"}
    direct_logs = [math.log(value) for value in direct]
    driver_logs = [math.log(value) for value in driver]
    if schedule == "concurrent_pairs":
        paired = [left - right for left, right in zip(direct_logs, driver_logs)]
        classical, hac = mean_variance_hac(paired)
        se = math.sqrt(max(classical, hac))
        degrees = float(SAMPLES - 1)
    else:
        direct_classical, direct_hac = mean_variance_hac(direct_logs)
        driver_classical, driver_hac = mean_variance_hac(driver_logs)
        direct_variance = max(direct_classical, direct_hac)
        driver_variance = max(driver_classical, driver_hac)
        se = math.sqrt(direct_variance + driver_variance)
        denominator = (direct_variance ** 2 + driver_variance ** 2) / (SAMPLES - 1)
        degrees = ((direct_variance + driver_variance) ** 2 / denominator
                   if denominator else float(2 * SAMPLES - 2))
    mean = statistics.fmean(direct_logs) - statistics.fmean(driver_logs)
    critical = student_quantile(0.975, degrees)
    lower = math.exp(mean - critical * se)
    upper = math.exp(mean + critical * se)
    bound_low, bound_high = 1 - MARGIN, 1 + MARGIN
    if se:
        p_low = 1 - student_cdf((mean - math.log(bound_low)) / se, degrees)
        p_high = student_cdf((mean - math.log(bound_high)) / se, degrees)
    else:
        p_low = float(mean <= math.log(bound_low))
        p_high = float(mean >= math.log(bound_high))
    equivalent = lower >= bound_low and upper <= bound_high
    return {
        **result, "geometric_mean_ratio": math.exp(mean),
        "confidence_95_ratio": [lower, upper],
        "equivalence_bounds": [bound_low, bound_high],
        "tost_p_value": max(p_low, p_high),
        "equivalent_at_95_ci": equivalent,
        "verdict": "equivalent" if equivalent else (
            "direct_significantly_slower" if lower > bound_high else
            "direct_significantly_faster" if upper < bound_low else "inconclusive"
        ),
    }


def one_request(args, run_id: str, model: str, phase: str, pair: int,
                route: str, order: int, writer, target, write_lock) -> dict:
    url = args.direct_url if route == "direct" else args.driver_url
    request = request_file(args, phase, pair, route)
    body = request.read_bytes()
    stem = f"{model}-{phase}-{pair:03d}-{route}"
    response_path = args.output / "responses" / f"{stem}.json"
    stderr_path = args.output / "responses" / f"{stem}.stderr"
    response_path.parent.mkdir(parents=True, exist_ok=True)
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    command = [
        "curl", "--silent", "--show-error", "--max-time", str(args.timeout_s),
        "--output", str(response_path),
        "--write-out", "{\"http_code\":%{response_code},\"total_s\":%{time_total},"
        "\"first_byte_s\":%{time_starttransfer}}",
        "--header", "Content-Type: application/json",
        "--data-binary", f"@{request}", url,
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    stderr_path.write_text(result.stderr, encoding="utf-8")
    timing = json.loads(result.stdout) if result.stdout.startswith("{") else {}
    response = response_path.read_bytes() if response_path.exists() else b""
    try:
        answer = json.loads(response)
    except (UnicodeDecodeError, json.JSONDecodeError):
        answer = {}
    usage = answer.get("usage", {}) if isinstance(answer, dict) else {}
    cached_tokens = (usage.get("prompt_tokens_details") or {}).get("cached_tokens")
    native_reference = getattr(args, "native_reference_projection", None)
    pe_sample = next_pe_state(args, route)
    pe, pe_delta = pe_sample if pe_sample else (None, None)
    row = {
        "run_id": run_id, "model": model, "phase": phase, "pair": pair,
        "route": route, "order": order, "schedule": args.schedule,
        "timestamp_utc": started,
        "polyasm_sha256": args.polyasm_sha256,
        "host_sha256": args.host_sha256,
        "url": url, "request_path": str(request), "request_sha256": sha256(body),
        "curl_exit": result.returncode, "http_code": timing.get("http_code", ""),
        "total_s": timing.get("total_s", ""),
        "first_byte_s": timing.get("first_byte_s", ""),
        "prompt_tokens": usage.get("prompt_tokens", ""),
        "completion_tokens": usage.get("completion_tokens", ""),
        "semantic_sha256": semantic_sha256(answer)
            if isinstance(answer, dict) and answer.get("choices") else "",
        "response_sha256": sha256(response),
        "response_path": str(response_path), "stderr_path": str(stderr_path),
        "native_semantic_match": (
            int(native_semantic_projection(answer) == native_reference)
            if native_reference is not None else ""
        ),
        "cached_tokens": cached_tokens if cached_tokens is not None else "",
        "pe_compile_count": pe[0] if pe else "",
        "pe_load_count": pe[1] if pe else "",
        "pe_resident_count": pe[2] if pe else "",
        "npu_launch_count": pe[3] if pe else "",
        "npu_invoke_count": pe[4] if pe else "",
        "offload_failures": pe[5] if pe else "",
        "pe_state_log_offset": pe[6] if pe else "",
        "pe_compile_delta": pe_delta[0] if pe_delta else "",
        "pe_load_delta": pe_delta[1] if pe_delta else "",
        "pe_resident_delta": pe_delta[2] if pe_delta else "",
        "npu_launch_delta": pe_delta[3] if pe_delta else "",
        "npu_invoke_delta": pe_delta[4] if pe_delta else "",
        "offload_failure_delta": pe_delta[5] if pe_delta else "",
    }
    for index, field in enumerate(EXTRA_FIELDS):
        row[field] = pe[index + 7] if pe and pe[index + 7] is not None else ""
    for index, field in enumerate(EXTRA_DELTA_FIELDS):
        row[field] = pe_delta[index + 6] if pe_delta and pe_delta[index + 6] is not None else ""
    for index, field in enumerate(TIME_FIELDS):
        row[field] = pe[index + 15] if pe and pe[index + 15] is not None else ""
    row["pe_digest"] = pe[20] if pe and pe[20] is not None else ""
    for index, field in enumerate(TIME_DELTA_FIELDS):
        row[field] = pe_delta[index + 14] if pe_delta and pe_delta[index + 14] is not None else ""
    with write_lock:
        writer.writerow(row)
        target.flush()
    if native_reference is not None and row["native_semantic_match"] != 1:
        raise ValueError(f"{route} {phase} {pair} response differs from saved native")
    print(f"{model} {phase} {pair:03d} {route}: HTTP {row['http_code']} "
          f"{row['total_s']}s tokens={row['completion_tokens']}", flush=True)
    return row


def stream_semantic_probe(args, route: str) -> None:
    source = request_file(args, "warmup", 1, route)
    request = json.loads(source.read_text(encoding="utf-8"))
    request["stream"] = True
    request_path = args.output / f"semantic-probe-{route}-request.json"
    request_bytes = (json.dumps(request, separators=(",", ":")) + "\n").encode()
    request_path.write_bytes(request_bytes)
    stream_path = args.output / f"semantic-probe-{route}.sse"
    error_path = args.output / f"semantic-probe-{route}.stderr"
    result = subprocess.run([
        "curl", "--silent", "--show-error", "--no-buffer",
        "--max-time", str(args.timeout_s), "--output", str(stream_path),
        "--write-out", "{\"http_code\":%{response_code},\"total_s\":%{time_total}}",
        "--header", "Content-Type: application/json",
        "--data-binary", f"@{request_path}", args.url,
    ], capture_output=True, text=True, check=False)
    error_path.write_text(result.stderr, encoding="utf-8")
    timing = json.loads(result.stdout) if result.stdout.startswith("{") else {}
    generated_ids = []
    prompt_ids = None
    done = False
    stream_text = stream_path.read_text(encoding="utf-8", errors="replace") \
        if stream_path.exists() else ""
    for line in stream_text.splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if data == "[DONE]":
            done = True
            continue
        event = json.loads(data)
        choices = event.get("choices") or []
        if not choices:
            continue
        choice = choices[0]
        prompt_ids = prompt_ids or event.get("prompt_token_ids") or choice.get("prompt_token_ids")
        token_ids = choice.get("token_ids")
        if isinstance(token_ids, list):
            generated_ids.extend(token_ids)
    pe_sample = next_pe_state(args, route)
    pe, pe_delta = pe_sample if pe_sample else (None, None)
    report = {
        "route": route, "request_sha256": sha256(request_bytes),
        "http_code": timing.get("http_code"), "total_s": timing.get("total_s"),
        "curl_exit": result.returncode, "sse_done": done,
        "prompt_token_ids": prompt_ids, "generated_token_ids": generated_ids,
        "npu_launch_delta": pe_delta[3] if pe_delta else None,
        "npu_invoke_delta": pe_delta[4] if pe_delta else None,
        "offload_failure_delta": pe_delta[5] if pe_delta else None,
        "pe_state_log_offset": pe[6] if pe else None,
        "pe_digest": pe[20] if pe else None,
        "token_id_visibility": (
            "visible" if generated_ids else
            "Harmony header token may be consumed by StreamVisible::Skip at max_tokens=1"
        ),
    }
    other = args.output / f"semantic-probe-{'driver' if route == 'direct' else 'direct'}.json"
    if other.exists():
        prior = json.loads(other.read_text(encoding="utf-8"))
        report["paired_generated_token_ids_equal"] = (
            generated_ids == prior["generated_token_ids"]
            if generated_ids and prior["generated_token_ids"] else None
        )
        report["paired_prompt_token_ids_equal"] = (
            prompt_ids == prior["prompt_token_ids"]
            if prompt_ids and prior["prompt_token_ids"] else None
        )
    report_path = args.output / f"semantic-probe-{route}.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report), flush=True)


def run(args) -> None:
    args.schedule = "concurrent_pairs"
    if bool(args.native_reference_request) != bool(args.native_reference_response):
        raise SystemExit("saved native comparison requires request and response together")
    native_request_sha = (file_sha256(args.native_reference_request)
                          if args.native_reference_request else None)
    args.native_reference_projection = (
        native_semantic_projection(json.loads(args.native_reference_response.read_text(
            encoding="utf-8"))) if args.native_reference_response else None
    )
    image_hashes = [file_sha256(path) for path in
                    (args.direct_image, args.driver_image)]
    host_hashes = [file_sha256(path) for path in
                   (args.direct_host, args.driver_host)]
    if image_hashes[0] != image_hashes[1]:
        raise SystemExit("both NPU routes require identical PolyASM bytes")
    if host_hashes[0] != host_hashes[1]:
        raise SystemExit("both NPU routes require identical gateway host bytes")
    args.polyasm_sha256 = image_hashes[0]
    args.host_sha256 = host_hashes[0]
    args.previous_pe_offsets = {}
    args.previous_pe_states = {}
    for route, log_path in (("direct", args.direct_pe_log), ("driver", args.driver_pe_log)):
        if not log_path.is_file():
            raise SystemExit(f"{route} PE state log missing: {log_path}")
        initial_pe_state = latest_pe_state(log_path)
        args.previous_pe_offsets[route] = initial_pe_state[6] if initial_pe_state else -1
        args.previous_pe_states[route] = initial_pe_state
    args.output.mkdir(parents=True, exist_ok=True)
    csv_path = args.output / "bench.csv"
    if csv_path.exists():
        raise SystemExit(f"choose a fresh output directory: {csv_path}")
    for phase, count in (("warmup", WARMUPS), ("sample", SAMPLES)):
        for pair in range(1, count + 1):
            requests = {}
            for route in ("direct", "driver"):
                request_path = request_file(args, phase, pair, route)
                request = json.loads(request_path.read_text(encoding="utf-8"))
                requests[route] = request
            if requests["direct"] != requests["driver"]:
                raise SystemExit(f"paired request workload differs at {phase} {pair}")
            if native_request_sha and any(
                file_sha256(request_file(args, phase, pair, route)) != native_request_sha
                for route in ("direct", "driver")
            ):
                raise SystemExit(f"saved native request bytes differ at {phase} {pair}")
    run_id = str(uuid.uuid4())
    with csv_path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        writer.writeheader()
        write_lock = threading.Lock()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
            for phase, count in (("warmup", WARMUPS), ("sample", SAMPLES)):
                for pair in range(1, count + 1):
                    routes = ("direct", "driver") if pair % 2 else ("driver", "direct")
                    calls = [workers.submit(
                        one_request, args, run_id, args.model, phase, pair,
                        route, order, writer, target, write_lock,
                    ) for order, route in enumerate(routes, 1)]
                    for call in concurrent.futures.as_completed(calls):
                        call.result()
    report = analyze(csv_path)
    report_path = args.output / "equivalence.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


def run_route(args) -> None:
    """Record one resident route; invoke once per route on a shared NPU set."""
    if not args.pe_log.is_file():
        raise SystemExit(f"route PE state log missing: {args.pe_log}")
    args.output.mkdir(parents=True, exist_ok=True)
    csv_path = args.output / "bench.csv"
    manifest_path = args.output / "manifest.json"
    image_hash = file_sha256(args.image)
    host_hash = file_sha256(args.host)
    if bool(args.native_reference_request) != bool(args.native_reference_response):
        raise SystemExit("saved native comparison requires request and response together")
    reference_request_hash = (file_sha256(args.native_reference_request)
                              if args.native_reference_request else None)
    reference_path = args.native_reference_response
    reference_hash = file_sha256(reference_path) if reference_path else None
    args.native_reference_projection = (
        native_semantic_projection(json.loads(reference_path.read_text(encoding="utf-8")))
        if reference_path else None
    )
    route = args.route
    existing = []
    resume_same_route = False
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest["polyasm_sha256"] != image_hash or manifest["host_sha256"] != host_hash:
            raise SystemExit("sequential routes require identical PolyASM and host bytes")
        if manifest.get("native_reference_sha256") != reference_hash:
            raise SystemExit("sequential routes require the same saved native response")
        if manifest.get("native_request_sha256") != reference_request_hash:
            raise SystemExit("sequential routes require the same saved native request")
        if manifest["model"] != args.model or manifest["schedule"] != "sequential_route_blocks":
            raise SystemExit("benchmark manifest model or schedule differs")
        with csv_path.open(newline="", encoding="utf-8") as source:
            existing = list(csv.DictReader(source))
        if args.resume_route and 0 < len(existing) < WARMUPS + SAMPLES \
                and {row["route"] for row in existing} == {route}:
            expected = [("warmup", pair) for pair in range(1, WARMUPS + 1)] \
                + [("sample", pair) for pair in range(1, SAMPLES + 1)]
            actual = [(row["phase"], int(row["pair"])) for row in existing]
            if actual != expected[:len(existing)]:
                raise SystemExit("route resume requires a contiguous trial prefix")
            resume_same_route = True
        elif len(existing) != WARMUPS + SAMPLES or {
            row["route"] for row in existing
        } != {"driver" if route == "direct" else "direct"}:
            raise SystemExit("first route must finish 5 warmups and 100 samples before second")
        run_id = manifest["run_id"]
        write_mode = "a"
    elif csv_path.exists():
        raise SystemExit("benchmark CSV requires its matching manifest")
    else:
        run_id = str(uuid.uuid4())
        manifest = {
            "run_id": run_id, "model": args.model,
            "schedule": "sequential_route_blocks",
            "polyasm_sha256": image_hash, "host_sha256": host_hash,
            "native_reference_sha256": reference_hash,
            "native_request_sha256": reference_request_hash,
            "native_reference_projection": args.native_reference_projection,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        write_mode = "w"
    for phase, count in (("warmup", WARMUPS), ("sample", SAMPLES)):
        for pair in range(1, count + 1):
            request_path = request_file(args, phase, pair, route)
            opposite = request_file(args, phase, pair,
                                    "driver" if route == "direct" else "direct")
            body = request_path.read_bytes()
            if body != opposite.read_bytes():
                raise SystemExit(f"paired request workload differs: {request_path}")
            if reference_request_hash and sha256(body) != reference_request_hash:
                raise SystemExit(f"saved native request bytes differ: {request_path}")
            if args.require_token_ids and json.loads(body).get("return_token_ids") is not True:
                raise SystemExit(f"request requires generated token IDs: {request_path}")
    args.schedule = "sequential_route_blocks"
    args.polyasm_sha256 = image_hash
    args.host_sha256 = host_hash
    args.direct_url = args.url if route == "direct" else ""
    args.driver_url = args.url if route == "driver" else ""
    args.direct_pe_log = args.pe_log if route == "direct" else None
    args.driver_pe_log = args.pe_log if route == "driver" else None
    initial_state = pe_state_at(args.pe_log, int(existing[-1]["pe_state_log_offset"])) \
        if resume_same_route else latest_pe_state(args.pe_log)
    args.previous_pe_offsets = {route: initial_state[6] if initial_state else -1}
    args.previous_pe_states = {route: initial_state}
    args.output.joinpath("responses").mkdir(exist_ok=True)
    first_warmup = existing[0] if resume_same_route else None
    completed = len(existing) if resume_same_route else 0
    ordinal = 0
    with csv_path.open(write_mode, newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        if write_mode == "w":
            writer.writeheader()
        write_lock = threading.Lock()
        for phase, count in (("warmup", WARMUPS), ("sample", SAMPLES)):
            if phase == "sample" and args.stream_semantic_probe:
                stream_semantic_probe(args, route)
            for pair in range(1, count + 1):
                ordinal += 1
                if ordinal <= completed:
                    continue
                row = one_request(args, run_id, args.model, phase, pair, route, 1,
                                  writer, target, write_lock)
                if args.strict_request_gate:
                    try:
                        response_data = json.loads(Path(row["response_path"]).read_text()) \
                            if row["http_code"] == 200 else {}
                    except (OSError, UnicodeError, json.JSONDecodeError):
                        response_data = {}
                    choices = response_data.get("choices") or []
                    generated_ids = choices[0].get("token_ids") if choices else None
                    checks = {
                        "http_200": row["curl_exit"] == 0 and row["http_code"] == 200,
                        "semantic_response": bool(row["semantic_sha256"]),
                        "completion_token": int(row["completion_tokens"] or 0) == 1,
                        "npu_invoked": int(row["npu_invoke_delta"] or 0) > 0,
                        "npu_launched": int(row["npu_launch_delta"] or 0) > 0,
                        "offload_failures_zero": (
                            row["offload_failure_delta"] != ""
                            and int(row["offload_failure_delta"]) == 0
                        ),
                        "resident_pe": int(row["pe_resident_count"] or 0) > 0,
                        "resident_weights": int(row["resident_weight_bytes"] or 0) > 0,
                    }
                    if args.require_token_ids:
                        checks["generated_token_ids"] = (
                            isinstance(generated_ids, list) and len(generated_ids) == 1
                            and all(isinstance(token_id, int) for token_id in generated_ids)
                        )
                    if args.native_reference_projection is not None:
                        checks["saved_native_response"] = row["native_semantic_match"] == 1
                        checks["cached_tokens_zero_when_reported"] = (
                            row["cached_tokens"] in ("", 0)
                        )
                    if phase == "warmup" and pair == 1:
                        fallback_lines = []
                        boundary = {"records": 0, "checked": 0, "matches": 0,
                                    "mismatches": 0}
                        with args.pe_log.open(encoding="utf-8", errors="replace") as source:
                            for line in source:
                                if "RNGD AOT NPU call uses proved portable fallback" in line:
                                    fallback_lines.append(line.strip())
                                if "RNGD MXFP4 FP32 boundary parity" in line:
                                    counts = re.search(
                                        r"checked=(\d+) matches=(\d+) mismatches=(\d+)", line
                                    )
                                    if counts:
                                        boundary["records"] += 1
                                        for key, value in zip(
                                            ("checked", "matches", "mismatches"),
                                            counts.groups(),
                                        ):
                                            boundary[key] += int(value)
                        gate = {
                            "route": route, "warmup": 1, "checks": checks,
                            "http_code": row["http_code"],
                            "total_s": row["total_s"],
                            "semantic_sha256": row["semantic_sha256"],
                            "generated_token_ids": generated_ids,
                            "npu_invoke_delta": row["npu_invoke_delta"],
                            "offload_failure_delta": row["offload_failure_delta"],
                            "pe_digest": row["pe_digest"],
                            "resident_weight_bytes": row["resident_weight_bytes"],
                            "portable_fallback_lines": fallback_lines[-32:],
                            "boundary_parity": boundary,
                        }
                        (args.output / f"warmup1-gate-{route}.json").write_text(
                            json.dumps(gate, indent=2) + "\n", encoding="utf-8"
                        )
                        print(json.dumps(gate), flush=True)
                    if not all(checks.values()):
                        raise SystemExit(f"{route} {phase} {pair} request gate failed: {checks}")
                if phase == "warmup" and pair == 1 and args.stop_after_first_warmup:
                    return
                if phase == "warmup" and pair == 1:
                    first_warmup = row
                if phase == "warmup" and pair == 2 and args.warmup2_max_s is not None:
                    gate = {
                        "route": route, "warmup": 2,
                        "measured_seconds": float(row["total_s"]),
                        "maximum_seconds": args.warmup2_max_s,
                        "continue_full_105": float(row["total_s"]) <= args.warmup2_max_s,
                        "first_npu_invoke_delta": first_warmup["npu_invoke_delta"],
                        "second_npu_invoke_delta": row["npu_invoke_delta"],
                        "prefix_cache_invoke_drop": (
                            int(row["npu_invoke_delta"] or 0)
                            < int(first_warmup["npu_invoke_delta"] or 0)
                        ),
                    }
                    (args.output / f"warmup2-gate-{route}.json").write_text(
                        json.dumps(gate, indent=2) + "\n", encoding="utf-8"
                    )
                    print(json.dumps(gate), flush=True)
                    if not gate["prefix_cache_invoke_drop"]:
                        raise SystemExit("warmup2 NPU invokes show no prefix cache reuse")
                    if not gate["continue_full_105"]:
                        raise SystemExit("warmup2 time gate selects the hyperfine route")
    if write_mode == "a" and not resume_same_route:
        report = analyze(csv_path)
        (args.output / "equivalence.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
        print(json.dumps(report, indent=2))


def analyze(path: Path) -> dict:
    with path.open(newline="", encoding="utf-8") as source:
        records = list(csv.DictReader(source))
    if not records:
        raise ValueError("benchmark CSV contains trial records")
    run_ids = {row["run_id"] for row in records}
    models = {row["model"] for row in records}
    if len(run_ids) != 1 or len(models) != 1:
        raise ValueError("one benchmark CSV carries one model and one run")
    schedules = {row.get("schedule") or "concurrent_pairs" for row in records}
    if len(schedules) != 1 or next(iter(schedules)) not in (
        "concurrent_pairs", "sequential_route_blocks"
    ):
        raise ValueError("one benchmark CSV carries one route schedule")
    schedule = next(iter(schedules))
    if schedule == "sequential_route_blocks":
        route_order = [row["route"] for row in records]
        transitions = sum(left != right for left, right in zip(route_order, route_order[1:]))
        if transitions != 1:
            raise ValueError("sequential benchmark requires one complete block per route")
    image_hashes = {row["polyasm_sha256"] for row in records}
    host_hashes = {row["host_sha256"] for row in records}
    if len(image_hashes) != 1 or len(host_hashes) != 1 \
            or not next(iter(image_hashes)) or not next(iter(host_hashes)):
        raise ValueError("both NPU routes require identical recorded image and host")
    expected = {("warmup", pair, route) for pair in range(1, WARMUPS + 1)
                for route in ("direct", "driver")}
    expected |= {("sample", pair, route) for pair in range(1, SAMPLES + 1)
                 for route in ("direct", "driver")}
    found = {(row["phase"], int(row["pair"]), row["route"]) for row in records}
    if len(records) != 2 * (WARMUPS + SAMPLES) or found != expected:
        raise ValueError("benchmark requires five warmups and one hundred samples per route")
    paired = {(row["phase"], int(row["pair"]), row["route"]): row for row in records}
    samples = {(int(row["pair"]), row["route"]): row for row in records
               if row["phase"] == "sample"}
    distinct_requests = {}
    for route in ("direct", "driver"):
        identities = [row["request_sha256"] for row in records if row["route"] == route]
        distinct_requests[route] = len(set(identities))
    native_flags = [row.get("native_semantic_match", "") for row in records]
    native_semantics_audited = any(flag not in ("", None) for flag in native_flags)
    if native_semantics_audited and any(flag != "1" for flag in native_flags):
        raise ValueError("every AOT response must match the saved native response")
    if any(row.get("cached_tokens") not in (None, "", "0") for row in records):
        raise ValueError("reported cached_tokens must remain zero")
    pe_report = {}
    state_fields = (
        "pe_compile_count", "pe_load_count", "pe_resident_count",
        "npu_launch_count", "npu_invoke_count", "offload_failures",
    )
    delta_fields = (
        "pe_compile_delta", "pe_load_delta", "pe_resident_delta",
        "npu_launch_delta", "npu_invoke_delta", "offload_failure_delta",
    )
    extra_keys = EXTRA_FIELDS + EXTRA_DELTA_FIELDS
    extra_present = [all(row.get(field) not in (None, "") for field in extra_keys)
                     for row in records]
    if any(extra_present) and not all(extra_present):
        raise ValueError("weight residency telemetry must cover every trial")
    weight_residency_audited = all(extra_present)
    time_keys = TIME_FIELDS + TIME_DELTA_FIELDS
    time_present = [all(row.get(field) not in (None, "") for field in time_keys)
                    for row in records]
    if any(time_present) and not all(time_present):
        raise ValueError("PE phase timing telemetry must cover every trial")
    pe_phase_timing_audited = all(time_present)
    digest_present = [bool(row.get("pe_digest")) for row in records]
    if any(digest_present) and not all(digest_present):
        raise ValueError("resident PE digests must cover every trial")
    pe_digest_audited = all(digest_present)
    for route in ("direct", "driver"):
        warmup_rows = [paired[("warmup", pair, route)] for pair in range(1, WARMUPS + 1)]
        measured_rows = [paired[("sample", pair, route)] for pair in range(1, SAMPLES + 1)]
        previous_offset = -1
        previous_state = None
        for row in warmup_rows + measured_rows:
            try:
                state = tuple(int(row[field]) for field in state_fields)
                delta = tuple(int(row[field]) for field in delta_fields)
                offset = int(row["pe_state_log_offset"])
            except (ValueError, KeyError, TypeError) as error:
                raise ValueError(f"{route} PE state missing from trial CSV") from error
            if offset <= previous_offset:
                raise ValueError(f"{route} PE state log must advance after every request")
            if min(delta) < 0:
                raise ValueError(f"{route} PE counters must advance monotonically")
            if previous_state is not None and delta != tuple(
                state[index] - previous_state[index] for index in range(6)
            ):
                raise ValueError(f"{route} per-request PE counter delta differs from state")
            if delta[3] <= 0 or delta[4] <= 0:
                raise ValueError(f"every {route} HTTP request must execute NPU work")
            if state[5] != 0 or delta[5] != 0:
                raise ValueError(f"{route} marked NPU calls require zero offload failures")
            previous_offset, previous_state = offset, state
        warm_state = tuple(int(warmup_rows[-1][field]) for field in state_fields[:3])
        if min(warm_state) <= 0:
            raise ValueError(f"{route} PE must be compiled, loaded and resident in warmup")
        for row in measured_rows:
            state = tuple(int(row[field]) for field in state_fields[:3])
            if state != warm_state:
                raise ValueError(f"{route} PE compile/load/residency changed during measurement")
            if any(int(row[field]) != 0 for field in delta_fields[:3]):
                raise ValueError(f"{route} PE must remain resident across measured requests")
        if pe_digest_audited:
            resident_digest = warmup_rows[-1]["pe_digest"]
            if any(row["pe_digest"] != resident_digest for row in measured_rows):
                raise ValueError(f"{route} resident PE image set changed during measurement")
            pe_report[f"{route}_resident_pe_digest"] = resident_digest
        pe_report[f"{route}_pe_state_after_warmup"] = dict(zip(
            ("compile_count", "load_count", "resident_pe_count"), warm_state
        ))
        pe_report[f"{route}_pe_state_after_samples"] = dict(zip(
            ("compile_count", "load_count", "resident_pe_count"),
            tuple(int(measured_rows[-1][field]) for field in state_fields[:3])
        ))
        pe_report[f"{route}_npu_launches_after_samples"] = int(measured_rows[-1]["npu_launch_count"])
        pe_report[f"{route}_npu_invokes_after_samples"] = int(measured_rows[-1]["npu_invoke_count"])
        pe_report[f"{route}_offload_failures_after_samples"] = int(measured_rows[-1]["offload_failures"])
        if weight_residency_audited:
            previous_extra = None
            for row in warmup_rows + measured_rows:
                state = tuple(int(row[field]) for field in EXTRA_FIELDS)
                delta = tuple(int(row[field]) for field in EXTRA_DELTA_FIELDS)
                if any(value < 0 for value in delta[:6]):
                    raise ValueError(f"{route} NPU transfer counters decreased")
                if previous_extra is not None and delta != tuple(
                    state[index] - previous_extra[index] for index in range(8)
                ):
                    raise ValueError(f"{route} weight residency delta differs from state")
                previous_extra = state
            warm_weight = tuple(int(warmup_rows[-1][field]) for field in
                                ("resident_weight_bytes", "resident_weight_count"))
            if min(warm_weight) <= 0:
                raise ValueError(f"{route} model weights must reside after warmup")
            for row in measured_rows:
                if tuple(int(row[field]) for field in
                         ("resident_weight_bytes", "resident_weight_count")) != warm_weight:
                    raise ValueError(f"{route} model weight residency changed during measurement")
                if any(int(row[field]) != 0 for field in (
                    "task_image_misses_delta", "weight_upload_bytes_delta", "weight_cache_misses_delta",
                    "resident_weight_bytes_delta", "resident_weight_count_delta",
                )):
                    raise ValueError(f"{route} model PE and weights must remain resident")
            pe_report[f"{route}_weight_state_after_warmup"] = dict(zip(
                ("resident_weight_bytes", "resident_weight_count"), warm_weight
            ))
        if pe_phase_timing_audited:
            previous_times = None
            for row in warmup_rows + measured_rows:
                state = tuple(int(row[field]) for field in TIME_FIELDS)
                delta = tuple(int(row[field]) for field in TIME_DELTA_FIELDS)
                if min(delta) < 0:
                    raise ValueError(f"{route} PE phase counters decreased")
                if previous_times is not None and delta != tuple(
                    state[index] - previous_times[index] for index in range(5)
                ):
                    raise ValueError(f"{route} PE phase delta differs from state")
                previous_times = state
            if any(int(row[field]) <= 0 for row in measured_rows
                   for field in TIME_DELTA_FIELDS):
                raise ValueError(f"{route} measured PE phases require positive duration and calls")
    for row in records:
        if int(row["curl_exit"]) != 0 or int(row["http_code"]) != 200:
            raise ValueError(f"HTTP request failed: {row['phase']} {row['pair']} {row['route']}")
    for phase, count in (("warmup", WARMUPS), ("sample", SAMPLES)):
        for pair in range(1, count + 1):
            direct = paired[(phase, pair, "direct")]
            driver = paired[(phase, pair, "driver")]
            if direct["request_sha256"] != driver["request_sha256"]:
                raise ValueError(f"paired request differs at {phase} {pair}")
            if int(direct["prompt_tokens"]) != int(driver["prompt_tokens"]):
                raise ValueError(f"prompt token count differs at {phase} {pair}")
            if int(direct["completion_tokens"]) <= 0 \
                    or int(direct["completion_tokens"]) != int(driver["completion_tokens"]):
                raise ValueError(f"completion token count differs at {phase} {pair}")
            if not direct["semantic_sha256"] \
                    or direct["semantic_sha256"] != driver["semantic_sha256"]:
                raise ValueError(f"model output differs at {phase} {pair}")
            if pe_digest_audited and phase == "sample" \
                    and direct["pe_digest"] != driver["pe_digest"]:
                raise ValueError(f"resident PE image set differs at measured pair {pair}")
    if pe_digest_audited and pe_report["direct_resident_pe_digest"] \
            != pe_report["driver_resident_pe_digest"]:
        raise ValueError("resident PE image set differs after warmup")
    ratios = []
    direct_logs = []
    driver_logs = []
    for pair in range(1, SAMPLES + 1):
        direct, driver = (samples[(pair, route)] for route in ("direct", "driver"))
        for row in (direct, driver):
            if int(row["curl_exit"]) != 0 or int(row["http_code"]) != 200:
                raise ValueError(f"measured HTTP request failed: pair {pair} {row['route']}")
            if float(row["total_s"]) <= 0.0:
                raise ValueError(f"measured latency is positive: pair {pair}")
        direct_log = math.log(float(direct["total_s"]))
        driver_log = math.log(float(driver["total_s"]))
        direct_logs.append(direct_log)
        driver_logs.append(driver_log)
        ratios.append(direct_log - driver_log)
    if schedule == "concurrent_pairs":
        mean = statistics.fmean(ratios)
        classical_variance, hac_variance = mean_variance_hac(ratios)
        classical_se = math.sqrt(classical_variance)
        hac_se = math.sqrt(hac_variance)
        se = max(classical_se, hac_se)
        degrees = float(SAMPLES - 1)
        analysis_method = (
            "paired log-ratio Student t, df=99, 95% two-sided confidence interval; "
            "Bartlett HAC lag 5 standard-error floor for serial correlation"
        )
    else:
        direct_classical, direct_hac = mean_variance_hac(direct_logs)
        driver_classical, driver_hac = mean_variance_hac(driver_logs)
        direct_variance = max(direct_classical, direct_hac)
        driver_variance = max(driver_classical, driver_hac)
        mean = statistics.fmean(direct_logs) - statistics.fmean(driver_logs)
        se = math.sqrt(direct_variance + driver_variance)
        classical_se = math.sqrt(direct_classical + driver_classical)
        hac_se = math.sqrt(direct_hac + driver_hac)
        denominator = (
            direct_variance ** 2 / (SAMPLES - 1)
            + driver_variance ** 2 / (SAMPLES - 1)
        )
        degrees = ((direct_variance + driver_variance) ** 2 / denominator
                   if denominator else float(2 * SAMPLES - 2))
        analysis_method = (
            "independent log-latency Welch t, 95% two-sided confidence interval; "
            "Bartlett HAC lag 5 standard-error floor for serial correlation; "
            "sequential route blocks retain possible time-order confounding"
        )
    critical = student_quantile(0.975, degrees)
    lower, upper = math.exp(mean - critical * se), math.exp(mean + critical * se)
    ratio = math.exp(mean)
    bound_low, bound_high = 1.0 - MARGIN, 1.0 + MARGIN
    if se:
        p_lower = 1.0 - student_cdf((mean - math.log(bound_low)) / se, degrees)
        p_upper = student_cdf((mean - math.log(bound_high)) / se, degrees)
        p_difference = 2.0 * min(
            student_cdf(mean / se, degrees),
            1.0 - student_cdf(mean / se, degrees),
        )
    else:
        p_lower = float(mean <= math.log(bound_low))
        p_upper = float(mean >= math.log(bound_high))
        p_difference = float(mean == 0.0)
    equivalent = lower >= bound_low and upper <= bound_high
    latency_summary = {}
    for route in ("direct", "driver"):
        values = [float(samples[(pair, route)]["total_s"])
                  for pair in range(1, SAMPLES + 1)]
        latency_summary[route] = {
            "mean_s": statistics.fmean(values),
            "median_s": statistics.median(values),
            "min_s": min(values),
            "max_s": max(values),
        }
    phase_report = {}
    if pe_phase_timing_audited:
        for pair in range(1, SAMPLES + 1):
            direct, driver = (samples[(pair, route)] for route in ("direct", "driver"))
            for field in ("upload_calls_delta", "download_calls_delta", "npu_launch_delta"):
                if int(direct[field]) != int(driver[field]):
                    raise ValueError(f"paired PE call method differs at pair {pair}: {field}")
        phase_report = {
            field: compare_counter_phase(samples, field, schedule)
            for field in ("upload_us_delta", "launch_us_delta", "download_us_delta")
        }
    phase_equivalent = (
        all(phase["equivalent_at_95_ci"] for phase in phase_report.values())
        if pe_phase_timing_audited else None
    )
    all_four_equivalent = (
        equivalent and phase_equivalent
        if pe_phase_timing_audited else None
    )
    paired_route_equivalent = (
        all_four_equivalent and weight_residency_audited and pe_digest_audited
        if pe_phase_timing_audited else None
    )
    return {
        "run_id": next(iter(run_ids)), "model": next(iter(models)),
        "polyasm_sha256": next(iter(image_hashes)),
        "host_sha256": next(iter(host_hashes)),
        "warmups_per_route": WARMUPS, "measured_pairs": SAMPLES,
        "schedule": schedule,
        "distinct_requests_per_route": distinct_requests,
        "native_semantics_audited": native_semantics_audited,
        "all_aot_responses_match_saved_native": (
            True if native_semantics_audited else None
        ),
        "measured_request_latency": latency_summary,
        "weight_residency_audited": weight_residency_audited,
        "pe_digest_audited": pe_digest_audited,
        "same_resident_pe_images_after_warmup": True if pe_digest_audited else None,
        "pe_phase_timing_audited": pe_phase_timing_audited,
        "same_pe_upload_launch_download_calls_all_100":
            True if pe_phase_timing_audited else None,
        "pe_phase_equivalent_at_95_ci": phase_equivalent,
        "all_four_http_and_pe_phases_equivalent_at_95_ci": all_four_equivalent,
        "paired_aot_routes_equivalent_at_95_ci": paired_route_equivalent,
        "comparison_scope": "same PolyASM and host AOT direct PCI versus own-driver transport",
        "native_serving_baseline_audited": False,
        "paired_route_gates": {
            "http_semantics_npu_invocation_and_zero_fallback": True,
            "weight_residency_audited": weight_residency_audited,
            "pe_digest_audited": pe_digest_audited,
            "pe_phase_timing_audited": pe_phase_timing_audited,
            "http_latency_ci_within_5_percent": equivalent,
            "upload_ci_within_5_percent": (
                phase_report["upload_us_delta"]["equivalent_at_95_ci"]
                if pe_phase_timing_audited else None
            ),
            "launch_ci_within_5_percent": (
                phase_report["launch_us_delta"]["equivalent_at_95_ci"]
                if pe_phase_timing_audited else None
            ),
            "download_ci_within_5_percent": (
                phase_report["download_us_delta"]["equivalent_at_95_ci"]
                if pe_phase_timing_audited else None
            ),
        },
        "pe_phase_comparison": phase_report,
        **pe_report,
        "metric": "whole_request_latency_direct_over_driver",
        "analysis": analysis_method,
        "degrees_of_freedom": degrees,
        "classical_standard_error_log_ratio": classical_se,
        "hac_standard_error_log_ratio": hac_se,
        "used_standard_error_log_ratio": se,
        "geometric_mean_ratio": ratio,
        "confidence_95_ratio": [lower, upper],
        "equivalence_bounds": [bound_low, bound_high],
        "tost_p_value": max(p_lower, p_upper),
        "difference_p_value": p_difference,
        "equivalent_at_95_ci": equivalent,
        "verdict": "equivalent" if equivalent else (
            "direct_significantly_slower" if lower > bound_high else
            "direct_significantly_faster" if upper < bound_low else "inconclusive"
        ),
        "source_csv": str(path),
    }


def generate_requests(args) -> None:
    if args.max_tokens < 1:
        raise SystemExit("max_tokens must be positive")
    model_ids = {
        "qwen": "furiosa-ai/Qwen2.5-0.5B-Instruct",
        "gpt": "furiosa-ai/gpt-oss-120b",
    }
    args.output.mkdir(parents=True, exist_ok=True)
    if any(args.output.iterdir()):
        raise SystemExit(f"choose an empty request directory: {args.output}")
    template = args.template_request.read_bytes() if args.template_request else None
    if template is not None:
        request = json.loads(template)
        if request.get("model") != model_ids[args.model]:
            raise SystemExit("request template model differs")
    for phase, count, offset in (("warmup", WARMUPS, 0), ("sample", SAMPLES, WARMUPS)):
        for pair in range(1, count + 1):
            trial = offset + pair - 1
            messages = [{"role": "user", "content": f"{trial:03d}: Reply with Hello."}]
            if args.model == "qwen":
                messages.insert(0, {"role": "system", "content": ""})
            request = {
                "model": model_ids[args.model],
                "messages": messages,
                "max_tokens": args.max_tokens,
                "temperature": 0,
                "stream": False,
            }
            if args.model == "gpt":
                request["reasoning_effort"] = "low"
            data = template if template is not None else (
                json.dumps(request, separators=(",", ":")).encode() + b"\n"
            )
            for route in ("direct", "driver"):
                (args.output / f"{phase}-{pair:03d}-{route}.json").write_bytes(data)
    print(f"wrote {2 * (WARMUPS + SAMPLES)} paired request files to {args.output}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    generate = sub.add_parser("generate")
    generate.add_argument("--model", choices=("qwen", "gpt"), required=True)
    generate.add_argument("--output", type=Path, required=True)
    generate.add_argument("--template-request", type=Path,
                          help="repeat these exact request bytes for all 105 trials")
    generate.add_argument("--max-tokens", type=int, default=1,
                          help="completion limit for generated requests")
    measure = sub.add_parser("run")
    measure.add_argument("--model", required=True)
    measure.add_argument("--direct-url", required=True)
    measure.add_argument("--driver-url", required=True)
    measure.add_argument("--direct-image", type=Path, required=True)
    measure.add_argument("--driver-image", type=Path, required=True)
    measure.add_argument("--direct-host", type=Path, required=True)
    measure.add_argument("--driver-host", type=Path, required=True)
    measure.add_argument("--request-dir", type=Path, required=True,
                         help="warmup-001-direct.json through sample-100-driver.json")
    measure.add_argument("--direct-pe-log", type=Path, required=True)
    measure.add_argument("--driver-pe-log", type=Path, required=True)
    measure.add_argument("--output", type=Path, required=True)
    measure.add_argument("--timeout-s", type=int, default=3600)
    measure.add_argument("--native-reference-request", type=Path)
    measure.add_argument("--native-reference-response", type=Path)
    route = sub.add_parser("run-route")
    route.add_argument("--model", required=True)
    route.add_argument("--route", choices=("direct", "driver"), required=True)
    route.add_argument("--url", required=True)
    route.add_argument("--image", type=Path, required=True)
    route.add_argument("--host", type=Path, required=True)
    route.add_argument("--request-dir", type=Path, required=True)
    route.add_argument("--pe-log", type=Path, required=True)
    route.add_argument("--output", type=Path, required=True)
    route.add_argument("--timeout-s", type=int, default=3600)
    route.add_argument("--warmup2-max-s", type=float,
                       help="record warmup 2 and select the shorter benchmark above this time")
    route.add_argument("--strict-request-gate", action="store_true",
                       help="require HTTP semantics, NPU work and zero offload failures for every request")
    route.add_argument("--stream-semantic-probe", action="store_true",
                       help="record an unmeasured SSE token-ID request after route warmups")
    route.add_argument("--stop-after-first-warmup", action="store_true",
                       help="record only the first functional warmup request")
    route.add_argument("--resume-route", action="store_true",
                       help="continue a recorded contiguous prefix in the same VM")
    route.add_argument("--require-token-ids", action="store_true",
                       help="require one generated token ID in every nonstream response")
    route.add_argument("--native-reference-response", type=Path,
                       help="require each response to match saved native IDs, content and usage")
    route.add_argument("--native-reference-request", type=Path,
                       help="require every request to use saved native JSON bytes")
    report = sub.add_parser("analyze")
    report.add_argument("csv", type=Path)
    repair = sub.add_parser("repair-pe")
    repair.add_argument("--csv", type=Path, required=True)
    repair.add_argument("--direct-pe-log", type=Path, required=True)
    repair.add_argument("--driver-pe-log", type=Path, required=True)
    repair.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "generate":
        generate_requests(args)
    elif args.command == "run":
        run(args)
    elif args.command == "run-route":
        run_route(args)
    elif args.command == "repair-pe":
        repair_pe_csv(args)
    else:
        json.dump(analyze(args.csv), sys.stdout, indent=2)
        print()


if __name__ == "__main__":
    main()
