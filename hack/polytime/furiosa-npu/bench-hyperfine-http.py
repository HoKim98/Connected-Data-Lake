#!/usr/bin/env python3
"""Record one GPT HTTP trial per hyperfine invocation and audit a fixed sample.

Run the direct and driver routes in separate, persistent four-card VMs. Hyperfine
controls the requested warmup and measured invocation counts. This bridge keeps
the existing per-request PE, weight, response and
phase CSV schema. The 105-run benchmark remains a separate, unchanged route.
"""

import argparse
import csv
import importlib.util
import json
import math
import statistics
import sys
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace


DEFAULT_BENCH = Path(__file__).with_name("bench.py")
MODEL = "furiosa-ai/gpt-oss-120b"
def load_bench(path: Path):
    spec = importlib.util.spec_from_file_location("npu_benchmark", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"benchmark module: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def assert_row(row: dict[str, str], warm: dict[str, str] | None,
               opposite: dict[str, str] | None) -> None:
    for field in ("pe_digest", "resident_weight_bytes", "resident_weight_count",
                  "upload_us_delta", "launch_us_delta", "download_us_delta",
                  "upload_calls_delta", "download_calls_delta"):
        if row[field] in ("", None):
            raise ValueError(f"required resident or phase telemetry missing: {field}")
    if int(row["curl_exit"]) != 0 or int(row["http_code"]) != 200:
        raise ValueError(f"HTTP trial failed: {row['route']} {row['phase']} {row['pair']}")
    if int(row["completion_tokens"]) <= 0 or not row["semantic_sha256"]:
        raise ValueError("HTTP response lacks generated-token evidence")
    response = json.loads(Path(row["response_path"]).read_text(encoding="utf-8"))
    choices = response.get("choices") or []
    token_ids = choices[0].get("token_ids") if choices else None
    if not isinstance(token_ids, list) or len(token_ids) != 1 or \
            not all(isinstance(token_id, int) for token_id in token_ids):
        raise ValueError("HTTP response requires one generated token ID")
    if int(row["npu_launch_delta"]) <= 0 or int(row["npu_invoke_delta"]) <= 0:
        raise ValueError("HTTP trial requires completed NPU work")
    if int(row["offload_failures"]) != 0 or int(row["offload_failure_delta"]) != 0:
        raise ValueError("marked NPU call failed")
    if warm is not None:
        for field in ("pe_compile_count", "pe_load_count", "pe_resident_count",
                      "pe_digest", "resident_weight_bytes", "resident_weight_count"):
            if row[field] != warm[field]:
                raise ValueError(f"warm resident state changed: {field}")
        for field in ("pe_compile_delta", "pe_load_delta", "pe_resident_delta",
                      "task_image_misses_delta", "weight_upload_bytes_delta",
                      "weight_cache_misses_delta", "resident_weight_bytes_delta",
                      "resident_weight_count_delta"):
            if int(row[field]) != 0:
                raise ValueError(f"measured request changed resident state: {field}")
    if opposite is not None:
        for field in ("request_sha256", "prompt_tokens", "completion_tokens",
                      "semantic_sha256"):
            if row[field] != opposite[field]:
                raise ValueError(f"paired responses differ: {field}")


def once(args) -> None:
    bench = load_bench(args.bench_script)
    args.output.mkdir(parents=True, exist_ok=True)
    csv_path = args.output / "bench.csv"
    manifest_path = args.output / "manifest.json"
    rows = read_rows(csv_path)
    own = [row for row in rows if row["route"] == args.route]
    other_route = "driver" if args.route == "direct" else "direct"
    other = [row for row in rows if row["route"] == other_route]
    if len(own) >= args.warmups + args.samples:
        raise ValueError(f"{args.route} already has all requested trials")
    if args.route == args.first_route and other:
        raise ValueError("first route stays in one contiguous VM block")
    if args.route != args.first_route and len(other) != args.warmups + args.samples:
        raise ValueError("second route starts after the first route completes")
    image_hash = bench.file_sha256(args.image)
    host_hash = bench.file_sha256(args.host)
    request = args.request_dir / (f"warmup-{len(own) + 1:03d}-{args.route}.json"
                                  if len(own) < args.warmups else
                                  f"sample-{len(own) - args.warmups + 1:03d}-{args.route}.json")
    paired = args.request_dir / request.name.replace(args.route, other_route)
    if request.read_bytes() != paired.read_bytes():
        raise ValueError(f"paired request bytes differ: {request}")
    if json.loads(request.read_text(encoding="utf-8")).get("return_token_ids") is not True:
        raise ValueError(f"request requires generated token IDs: {request}")
    template_hash = bench.file_sha256(request)
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for key, value in (("polyasm_sha256", image_hash), ("host_sha256", host_hash),
                           ("request_sha256", template_hash), ("samples", args.samples),
                           ("warmups", args.warmups),
                           ("benchmark_tool", args.benchmark_tool),
                           ("model", MODEL), ("first_route", args.first_route)):
            if manifest[key] != value:
                raise ValueError(f"sequential route manifest changed: {key}")
    elif rows:
        raise ValueError("trial CSV requires its manifest")
    else:
        manifest = {"run_id": str(uuid.uuid4()), "model": MODEL,
                    "schedule": "sequential_route_blocks", "warmups": args.warmups,
                    "samples": args.samples, "first_route": args.first_route,
                    "benchmark_tool": args.benchmark_tool,
                    "workload": "one exact repeated request template",
                    "warmup_measurement_boundary": "hyperfine fixed invocations",
                    "confidence_looks": [0.95, 0.975],
                    "polyasm_sha256": image_hash,
                    "host_sha256": host_hash, "request_sha256": template_hash}
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n",
                                 encoding="utf-8")
    previous = (bench.pe_state_at(args.pe_log, int(own[-1]["pe_state_log_offset"]))
                if own else bench.latest_pe_state(args.pe_log))
    probe_path = args.output / f"semantic-probe-{args.route}.json"
    if len(own) == args.warmups and probe_path.exists():
        probe = json.loads(probe_path.read_text(encoding="utf-8"))
        if probe.get("pe_state_log_offset") is not None:
            previous = bench.pe_state_at(args.pe_log, int(probe["pe_state_log_offset"]))
    state = SimpleNamespace(
        output=args.output, request_dir=args.request_dir, timeout_s=args.timeout_s,
        schedule="sequential_route_blocks", polyasm_sha256=image_hash,
        host_sha256=host_hash,
        direct_url=args.url if args.route == "direct" else "",
        driver_url=args.url if args.route == "driver" else "",
        direct_pe_log=args.pe_log if args.route == "direct" else None,
        driver_pe_log=args.pe_log if args.route == "driver" else None,
        previous_pe_offsets={args.route: previous[6] if previous else -1},
        previous_pe_states={args.route: previous},
    )
    if len(own) < args.warmups:
        phase, pair = "warmup", len(own) + 1
    else:
        phase, pair = "sample", len(own) - args.warmups + 1
    with csv_path.open("a" if rows else "w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=bench.FIELDS)
        if not rows:
            writer.writeheader()
        bench.one_request(state, manifest["run_id"], MODEL, phase, pair,
                          args.route, 1, writer, target, threading.Lock())
    result = read_rows(csv_path)[-1]
    warm = (own[args.warmups - 1] if phase == "sample" else None)
    opposite = next((row for row in other if row["phase"] == phase
                     and int(row["pair"]) == pair), None)
    assert_row(result, warm, opposite)
    if phase == "warmup" and pair == args.warmups:
        state.url = args.url
        state.pe_log = args.pe_log
        bench.stream_semantic_probe(state, args.route)


def analyze(args) -> None:
    bench = load_bench(args.bench_script)
    bench.WARMUPS = args.warmups
    bench.SAMPLES = args.samples
    rows = read_rows(args.output / "bench.csv")
    expected_count = 2 * (args.warmups + args.samples)
    if len(rows) != expected_count:
        raise ValueError(f"{expected_count} HTTP trial rows required, got {len(rows)}")
    for route, path in (("direct", args.direct_json), ("driver", args.driver_json)):
        data = json.loads(path.read_text(encoding="utf-8"))
        if len(data["results"]) != 1 or len(data["results"][0]["times"]) != args.samples:
            raise ValueError(f"hyperfine {route} measured run count differs")
    original = bench.student_quantile
    reports = {}
    for confidence, quantile in (("95", 0.975), ("97.5", 0.9875)):
        bench.student_quantile = lambda probability, degrees, q=quantile: original(
            q if probability == 0.975 else probability, degrees)
        report = bench.analyze(args.output / "bench.csv")
        if not all(report[key] for key in ("weight_residency_audited",
                                           "pe_digest_audited", "pe_phase_timing_audited",
                                           "same_resident_pe_images_after_warmup")):
            raise ValueError("GPT formal benchmark requires resident PE, weight and phase evidence")
        report["confidence_level"] = float(confidence) / 100
        report["analysis"] = report["analysis"].replace("95%", confidence + "%")
        report["look"] = args.look
        report["look_count"] = 2
        report["familywise_alpha_bound"] = 0.05 if confidence == "97.5" else None
        report[f"same_pe_upload_launch_download_calls_all_{args.samples}"] = report.pop(
            "same_pe_upload_launch_download_calls_all_100")
        if confidence == "97.5":
            report["confidence_97_5_ratio"] = report.pop("confidence_95_ratio")
            report["equivalent_at_97_5_ci"] = report.pop("equivalent_at_95_ci")
            report["pe_phase_equivalent_at_97_5_ci"] = report.pop(
                "pe_phase_equivalent_at_95_ci")
            for phase in report["pe_phase_comparison"].values():
                phase["confidence_97_5_ratio"] = phase.pop("confidence_95_ratio")
                phase["equivalent_at_97_5_ci"] = phase.pop("equivalent_at_95_ci")
        reports[confidence] = report
    path = args.output / "equivalence-hyperfine.json"
    path.write_text(json.dumps(reports, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(path), "95_ci": reports["95"]["confidence_95_ratio"],
                      "97.5_ci": reports["97.5"]["confidence_97_5_ratio"],
                      "familywise_decision":
                          reports["97.5"]["equivalent_at_97_5_ci"] and
                          reports["97.5"]["pe_phase_equivalent_at_97_5_ci"]},
                     indent=2))


def two_segment_metric(bench, first: list[dict[str, str]],
                       second: list[dict[str, str]], field: str,
                       per_segment: int) -> dict:
    """Compare two route blocks with session-aware Bartlett HAC variance."""
    means = {}
    contributions = []
    for route in ("direct", "driver"):
        segments = []
        for rows in (first, second):
            values = [float(row[field]) for row in rows
                      if row["phase"] == "sample" and row["route"] == route]
            if len(values) != per_segment or min(values) <= 0:
                raise ValueError(f"second look requires {per_segment} positive {field} values per route")
            segments.append([math.log(value) for value in values])
        means[route] = statistics.fmean(segments[0] + segments[1])
        for values in segments:
            classical, hac = bench.mean_variance_hac(values)
            contributions.append(max(classical, hac) / 4.0)
    variance = sum(contributions)
    degrees = (variance * variance /
               sum(value * value / (per_segment - 1) for value in contributions)
               if variance else float(4 * (per_segment - 1)))
    center = means["direct"] - means["driver"]
    interval = {}
    for label, quantile in (("95", 0.975), ("97.5", 0.9875)):
        radius = bench.student_quantile(quantile, degrees) * math.sqrt(variance)
        lower, upper = math.exp(center - radius), math.exp(center + radius)
        interval[label] = {"ratio": math.exp(center), "ci": [lower, upper],
                           "equivalent": lower >= 0.95 and upper <= 1.05}
    return {"field": field, "degrees_of_freedom": degrees,
            "method": "four independent route-session HAC contributions; Welch t",
            **interval}


def analyze_two(args) -> None:
    if args.first_output is None:
        raise ValueError("second look requires the first segment output directory")
    bench = load_bench(args.bench_script)
    bench.WARMUPS = args.warmups
    bench.SAMPLES = args.samples
    first_path = args.first_output / "bench.csv"
    second_path = args.output / "bench.csv"
    first_report = bench.analyze(first_path)
    second_report = bench.analyze(second_path)
    for report in (first_report, second_report):
        if not all(report[key] for key in ("weight_residency_audited",
                                           "pe_digest_audited", "pe_phase_timing_audited")):
            raise ValueError("both sessions require full PE, weight and PCI phase telemetry")
    for field in ("polyasm_sha256", "host_sha256", "model"):
        if first_report[field] != second_report[field]:
            raise ValueError(f"second look artifact changed: {field}")
    if first_report.get("direct_resident_pe_digest") != second_report.get(
            "direct_resident_pe_digest") or first_report.get(
            "driver_resident_pe_digest") != second_report.get(
            "driver_resident_pe_digest"):
        raise ValueError("resident PE image set changed between benchmark segments")
    first, second = read_rows(first_path), read_rows(second_path)
    for rows in (first, second):
        hashes = {row["request_sha256"] for row in rows}
        if len(hashes) != 1:
            raise ValueError("two-look GPT benchmark uses one repeated template")
    if first[0]["request_sha256"] != second[0]["request_sha256"]:
        raise ValueError("request template changed between segments")
    metrics = {field: two_segment_metric(bench, first, second, field, args.samples)
               for field in ("total_s", "upload_us_delta", "launch_us_delta",
                             "download_us_delta")}
    decision = all(result["97.5"]["equivalent"] for result in metrics.values())
    report = {
        "look": 2, "measured_per_route": 2 * args.samples,
        "warmups_per_route_per_segment": args.warmups,
        "confidence_for_familywise_decision": 0.975,
        "two_look_familywise_alpha_bound": 0.05,
        "same_polyasm_sha256": first_report["polyasm_sha256"],
        "same_host_sha256": first_report["host_sha256"],
        "first_segment": str(first_path), "second_segment": str(second_path),
        "each_segment_residency_audited": True,
        "latency_and_pci_phase_equivalent": decision,
        "metrics": metrics,
    }
    path = args.output / "equivalence-two-look.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(path), "equivalent": decision}, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("once", "analyze", "analyze-two"))
    parser.add_argument("--bench-script", type=Path, default=DEFAULT_BENCH)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--benchmark-tool", default="hyperfine")
    parser.add_argument("--look", type=int, default=1)
    parser.add_argument("--route", choices=("direct", "driver"))
    parser.add_argument("--first-route", choices=("direct", "driver"), default="direct")
    parser.add_argument("--url")
    parser.add_argument("--image", type=Path)
    parser.add_argument("--host", type=Path)
    parser.add_argument("--request-dir", type=Path)
    parser.add_argument("--pe-log", type=Path)
    parser.add_argument("--timeout-s", type=int, default=3600)
    parser.add_argument("--direct-json", type=Path)
    parser.add_argument("--driver-json", type=Path)
    parser.add_argument("--first-output", type=Path)
    args = parser.parse_args()
    if args.samples < 2:
        parser.error("sample count requires at least two measured requests per route")
    if args.warmups < 1:
        parser.error("warmup count requires at least one request per route")
    if args.command == "once":
        if any(value is None for value in (args.route, args.url, args.image, args.host,
                                           args.request_dir, args.pe_log)):
            parser.error("once requires route, URL, stage files, request directory and PE log")
        once(args)
    elif args.command == "analyze":
        if args.direct_json is None or args.driver_json is None:
            parser.error("analysis requires both hyperfine JSON files")
        analyze(args)
    else:
        analyze_two(args)


if __name__ == "__main__":
    main()
