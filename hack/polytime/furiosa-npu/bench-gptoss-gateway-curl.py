#!/usr/bin/env python3
"""Turn the GPT-OSS gateway's identical cURL loop into bench.csv rows.

The endpoint returns a complete JSON response after decoding. Its cURL
start-transfer time therefore measures the response head, and the CSV leaves
token-first-byte and inter-token latency empty. Whole-request token rate uses
the returned usage count and cURL's total request time.
"""

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path


MARKER = b"\nCURL-WRITE-OUT "
HEADER = (
    "system", "provenance", "index", "http_code", "ttft_s", "total_s",
    "prompt_tokens", "completion_tokens", "tpot_ms", "tokens_per_s",
)


def rows(directory: Path, provenance_root: str):
    for path in sorted(
        directory.glob("run-*.txt"),
        key=lambda value: int(re.fullmatch(r"run-(\d+)\.txt", value.name)[1]),
    ):
        raw = path.read_bytes()
        body, separator, stats = raw.rpartition(MARKER)
        if not separator:
            raise ValueError(f"missing cURL write-out block: {path}")
        timing = json.loads(stats.strip())
        try:
            response = json.loads(body)
        except json.JSONDecodeError:
            response = {}
        usage = response.get("usage", {}) if isinstance(response, dict) else {}
        code = timing.get("response_code")
        total = timing.get("time_total")
        prompt = usage.get("prompt_tokens")
        completion = usage.get("completion_tokens")
        rate = (
            f"{completion / total:.6f}"
            if code == 200 and isinstance(completion, int)
            and isinstance(total, (int, float)) and total > 0
            else ""
        )
        yield (
            "wasm_direct_gateway_gptoss_4card",
            f"{provenance_root}/{path.name}#{hashlib.sha256(raw).hexdigest()}",
            path.stem.removeprefix("run-"),
            code if code is not None else "",
            "",
            f"{total:.6f}" if isinstance(total, (int, float)) else "",
            prompt if isinstance(prompt, int) else "",
            completion if isinstance(completion, int) else "",
            "",
            rate,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--provenance-root", required=True)
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(HEADER)
    writer.writerows(rows(args.directory, args.provenance_root.rstrip("/")))


if __name__ == "__main__":
    main()
