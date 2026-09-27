#!/usr/bin/env python3
"""Summarize a partial sequential GPT 105-run CSV for milestone reports."""

import argparse
import csv
import json
import statistics
from datetime import datetime, timedelta, timezone
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--route", choices=("direct", "driver"), required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with args.csv.open(newline="", encoding="utf-8") as source:
        rows = [row for row in csv.DictReader(source) if row["route"] == args.route]
    warmups = [row for row in rows if row["phase"] == "warmup"]
    samples = [row for row in rows if row["phase"] == "sample"]
    seconds = [float(row["total_s"]) for row in samples]
    token_ids = []
    for row in samples:
        try:
            response = json.loads(Path(row["response_path"]).read_text(encoding="utf-8"))
            token_ids.append(response["choices"][0].get("token_ids"))
        except (OSError, UnicodeError, ValueError, IndexError, KeyError, TypeError):
            token_ids.append(None)
    last = rows[-1] if rows else None
    if last and seconds:
        last_start = datetime.fromisoformat(last["timestamp_utc"])
        last_end = last_start + timedelta(seconds=float(last["total_s"]))
        projected_end = last_end + timedelta(
            seconds=(100 - len(samples)) * statistics.mean(seconds[-10:])
        )
    else:
        projected_end = None
    int_fields = (
        "npu_invoke_delta", "npu_launch_delta", "pe_compile_delta",
        "pe_load_delta", "task_image_misses_delta", "weight_upload_bytes_delta",
        "weight_cache_misses_delta", "offload_failure_delta",
    )
    report = {
        "route": args.route,
        "warmups": len(warmups),
        "measured": len(samples),
        "measured_http_codes": sorted({row["http_code"] for row in samples}),
        "measured_completion_tokens": sorted({row["completion_tokens"] for row in samples}),
        "measured_semantic_shas": sorted({row["semantic_sha256"] for row in samples}),
        "measured_token_ids": sorted({str(ids) for ids in token_ids}),
        "measured_latency_seconds": {
            "min": min(seconds) if seconds else None,
            "max": max(seconds) if seconds else None,
            "mean": statistics.mean(seconds) if seconds else None,
            "median": statistics.median(seconds) if seconds else None,
            "last_ten_mean": statistics.mean(seconds[-10:]) if seconds else None,
        },
        "measured_counter_deltas": {
            field: sum(int(row[field]) for row in samples if row[field] != "")
            for field in int_fields
        },
        "measured_npu_invoke_range": (
            [min(int(row["npu_invoke_delta"]) for row in samples),
             max(int(row["npu_invoke_delta"]) for row in samples)]
            if samples else None
        ),
        "measured_pe_digest_count": len({row["pe_digest"] for row in samples}),
        "measured_resident_weight_bytes_range": (
            [min(int(row["resident_weight_bytes"]) for row in samples),
             max(int(row["resident_weight_bytes"]) for row in samples)]
            if samples else None
        ),
        "projected_sample_100_end_utc": (
            projected_end.astimezone(timezone.utc).isoformat()
            if projected_end else None
        ),
    }
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")


if __name__ == "__main__":
    main()
