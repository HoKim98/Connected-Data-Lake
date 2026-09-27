#!/usr/bin/env bash
# Measures an OpenAI-compatible chat endpoint with one fixed cURL loop.
#
# The same script, with the same request body, measures both servers the
# comparison needs: the polytime guest behind `wasm-direct gateway` and the
# official `furiosa-llm serve furiosa-ai/gpt-oss-120b`. Every request is an
# independent cURL process with a fresh connection, run one after another.
#
# Usage:
#   measure-chat-completions.sh URL LABEL OUT_DIR [REQUESTS] [WARMUP] [MAX_TOKENS]
#
# Writes OUT_DIR/LABEL.csv with one raw row per request and
# OUT_DIR/LABEL.summary.json with the figures derived from those rows.
#
# Each request streams with usage included, and every streamed line is
# stamped on arrival. TTFT is the arrival of the first chunk that carries
# output text, reasoning or content. TPOT is the span from that chunk to the
# last text-carrying chunk, divided by completion_tokens - 1. A server that
# answers without streaming yields one text chunk, and its row carries TTFT
# equal to the total time and no TPOT. Warm-up requests stay out of the CSV.

set -euo pipefail

url=${1:?url}
label=${2:?label}
out=${3:?out_dir}
requests=${4:-20}
warmup=${5:-2}
max_tokens=${6:-256}

mkdir -p "$out"

body=$(cat <<EOF
{"model": "furiosa-ai/gpt-oss-120b",
 "messages": [{"role": "user",
   "content": "Explain in three sentences how a systolic array multiplies two matrices."}],
 "max_tokens": $max_tokens,
 "temperature": 0,
 "reasoning_effort": "low",
 "stream": true,
 "stream_options": {"include_usage": true}}
EOF
)

python3 - "$url" "$label" "$out" "$requests" "$warmup" "$max_tokens" "$body" <<'PY'
import csv, json, statistics, subprocess, sys, time

url, label, out, requests, warmup, max_tokens, body = sys.argv[1:8]
requests, warmup, max_tokens = int(requests), int(warmup), int(max_tokens)

def one():
    command = ["curl", "-sS", "--no-keepalive", "-N",
               "-H", "Content-Type: application/json", "-d", body,
               "-w", "\n__HTTP__ %{http_code}\n", url]
    start = time.perf_counter()
    first = last = None
    usage = {}
    code = "000"
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                          bufsize=1) as process:
        for line in process.stdout:
            now = time.perf_counter() - start
            line = line.strip()
            if line.startswith("__HTTP__"):
                code = line.split()[1]
                continue
            payload = line[5:].strip() if line.startswith("data:") else line
            if not payload or payload == "[DONE]":
                continue
            try:
                chunk = json.loads(payload)
            except ValueError:
                continue
            if chunk.get("usage"):
                usage = chunk["usage"]
            for choice in chunk.get("choices") or []:
                part = choice.get("delta") or choice.get("message") or {}
                if part.get("content") or part.get("reasoning") \
                        or part.get("reasoning_content"):
                    first = now if first is None else first
                    last = now
    total = time.perf_counter() - start
    return code, first, last, total, usage

for _ in range(warmup):
    one()

rows = []
for index in range(1, requests + 1):
    code, first, last, total, usage = one()
    completion = usage.get("completion_tokens")
    tpot = rate = None
    if isinstance(completion, int) and completion > 1 and first is not None \
            and last is not None and last > first:
        tpot = (last - first) / (completion - 1) * 1000
    if isinstance(completion, int) and completion > 0 and total > 0:
        rate = completion / total
    rows.append({
        "index": index, "http_code": code,
        "ttft_s": "" if first is None else f"{first:.6f}",
        "total_s": f"{total:.6f}",
        "prompt_tokens": usage.get("prompt_tokens", ""),
        "completion_tokens": "" if completion is None else completion,
        "tpot_ms": "" if tpot is None else f"{tpot:.3f}",
        "tokens_per_s": "" if rate is None else f"{rate:.3f}",
    })

with open(f"{out}/{label}.csv", "w", newline="") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)

ok = [r for r in rows if r["http_code"] == "200"]

def describe(name):
    values = [float(r[name]) for r in ok if r[name] not in ("", None)]
    if not values:
        return None
    ordered = sorted(values)
    p90 = ordered[min(len(ordered) - 1, int(round(0.9 * (len(ordered) - 1))))]
    return {"count": len(values), "median": statistics.median(values),
            "mean": statistics.fmean(values), "p90": p90,
            "min": ordered[0], "max": ordered[-1],
            "stdev": statistics.stdev(values) if len(values) > 1 else 0.0}

summary = {
    "label": label, "url": url, "requests": requests,
    "warmup_excluded": warmup, "max_tokens": max_tokens,
    "http_200": len(ok), "http_other": len(rows) - len(ok),
    "ttft_s": describe("ttft_s"), "total_s": describe("total_s"),
    "completion_tokens": describe("completion_tokens"),
    "tpot_ms": describe("tpot_ms"), "tokens_per_s": describe("tokens_per_s"),
}
with open(f"{out}/{label}.summary.json", "w") as stream:
    json.dump(summary, stream, indent=2)
print(json.dumps(summary, indent=2))
PY
