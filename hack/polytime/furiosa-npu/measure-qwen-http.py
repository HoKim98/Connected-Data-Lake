#!/usr/bin/env python3
"""Record repeated VM cURL calls against either Qwen HTTP server in bench.csv."""

import argparse
import csv
import json
import shlex
import subprocess
from pathlib import Path


def remote(remote_host: str, command: list[str]) -> str:
    source = " ".join(shlex.quote(part) for part in command)
    result = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", remote_host, source],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--system", required=True)
    parser.add_argument("--remote", default="furiosa-npu-sandbox")
    parser.add_argument("--url", required=True)
    parser.add_argument("--request", required=True)
    parser.add_argument("--results", required=True)
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument(
        "--bench",
        type=Path,
        default=Path("contrib/polytime-machine-npu/bench.csv"),
    )
    args = parser.parse_args()
    if args.count < 1:
        raise ValueError("count must be positive")
    if args.system.startswith("official_driver") and args.bench.exists():
        with args.bench.open(newline="") as source:
            if any(row[0] == args.system for row in csv.reader(source)):
                print(f"{args.system}: existing reference rows retained")
                return

    remote(args.remote, ["mkdir", "-p", args.results])
    for index in range(1, args.count + 1):
        response = f"{args.results}/{args.system}-{index:02d}.json"
        headers = f"{args.results}/{args.system}-{index:02d}.headers"
        metric = remote(
            args.remote,
            [
                "curl", "--silent", "--show-error", "--max-time", "3600",
                "-D", headers, "-o", response,
                "-w", "%{http_code},%{time_starttransfer},%{time_total},%{size_download}",
                "-H", "Content-Type: application/json",
                "--data-binary", f"@{args.request}", args.url,
            ],
        )
        code, ttft, total, size = metric.rsplit(",", 3)
        payload = remote(args.remote, ["cat", response])
        digest = remote(args.remote, ["sha256sum", response]).split()[0]
        answer = json.loads(payload)
        usage = answer.get("usage", {})
        prompt = int(usage.get("prompt_tokens", 0))
        completion = int(usage.get("completion_tokens", 0))
        throughput = f"{completion / float(total):.3f}" if completion else ""
        row = [
            args.system, f"remote:{response}#{digest}", index, code,
            ttft, total, prompt, completion, "", throughput,
        ]
        with args.bench.open("a", newline="") as target:
            csv.writer(target).writerow(row)
        print(
            f"{args.system} {index}/{args.count}: HTTP {code}, "
            f"{ttft}s first byte, {total}s total, {size} bytes, "
            f"{completion} generated tokens",
            flush=True,
        )


if __name__ == "__main__":
    main()
