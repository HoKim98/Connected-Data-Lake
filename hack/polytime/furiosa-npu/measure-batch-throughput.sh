#!/usr/bin/env bash
# Measures aggregate decode throughput of an OpenAI-compatible chat endpoint
# at a fixed batch of concurrent streams, with cURL doing every request.
#
# This is the shape of FuriosaAI's published qwen3:32b figure, "batch size of
# 32 (b32) improved from approximately 750 TPS to 1,100 TPS": BATCH streams
# open at once, each asking for the same completion length.
#
# Usage:
#   measure-batch-throughput.sh URL MODEL LABEL OUT_DIR [BATCH] [ROUNDS] [MAX_TOKENS]
#
# For each round it records, per stream, the arrival of the first and last
# text-carrying chunk and the completion_tokens usage reports. Decode TPS for
# a round is the sum of (completion_tokens - 1) over streams, divided by the
# span from the latest first-token arrival to the earliest last-token
# arrival, the window in which every stream is decoding at once. The round
# also reports the looser figure, all completion tokens over the whole wall
# time. One warm-up round runs first and stays out of the rows.

set -euo pipefail

url=${1:?url}
model=${2:?model}
label=${3:?label}
out=${4:?out_dir}
batch=${5:-32}
rounds=${6:-5}
max_tokens=${7:-512}

mkdir -p "$out"

python3 - "$url" "$model" "$label" "$out" "$batch" "$rounds" "$max_tokens" <<'PY'
import json, statistics, subprocess, sys, threading, time

url, model, label, out, batch, rounds, max_tokens = sys.argv[1:8]
batch, rounds, max_tokens = int(batch), int(rounds), int(max_tokens)

body = json.dumps({
    "model": model,
    "messages": [{"role": "user", "content":
        "Write a detailed technical essay on how systolic arrays multiply "
        "matrices, covering dataflow, tiling and accumulation."}],
    "max_tokens": max_tokens, "temperature": 0, "ignore_eos": True,
    "stream": True, "stream_options": {"include_usage": True},
})

def stream(start, result):
    command = ["curl", "-sS", "--no-keepalive", "-N",
               "-H", "Content-Type: application/json", "-d", body,
               "-w", "\n__HTTP__ %{http_code}\n", url]
    first = last = None
    usage, code = {}, "000"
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
                part = choice.get("delta") or {}
                if part.get("content") or part.get("reasoning") \
                        or part.get("reasoning_content"):
                    first = now if first is None else first
                    last = now
    result.update(code=code, first=first, last=last,
                  tokens=usage.get("completion_tokens"))

def round_once():
    start = time.perf_counter()
    results = [dict() for _ in range(batch)]
    threads = [threading.Thread(target=stream, args=(start, r)) for r in results]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - start
    ok = [r for r in results if r.get("code") == "200"
          and isinstance(r.get("tokens"), int) and r.get("first") is not None]
    decode_tps = wall_tps = None
    if len(ok) == batch:
        window = min(r["last"] for r in ok) - max(r["first"] for r in ok)
        if window > 0:
            decode_tps = sum(r["tokens"] - 1 for r in ok) / window
        wall_tps = sum(r["tokens"] for r in ok) / wall
    return {"streams_ok": len(ok), "streams": batch, "wall_s": wall,
            "tokens": [r.get("tokens") for r in results],
            "decode_tps": decode_tps, "wall_tps": wall_tps}

round_once()
rows = []
for index in range(1, rounds + 1):
    row = round_once()
    row["round"] = index
    rows.append(row)
    print(json.dumps({k: row[k] for k in ("round", "streams_ok", "wall_s",
                                            "decode_tps", "wall_tps")}),
          flush=True)

def describe(name):
    values = [r[name] for r in rows if r[name] is not None]
    if not values:
        return None
    return {"count": len(values), "median": statistics.median(values),
            "min": min(values), "max": max(values)}

summary = {"label": label, "url": url, "model": model, "batch": batch,
           "rounds": rounds, "max_tokens": max_tokens,
           "decode_tps": describe("decode_tps"),
           "wall_tps": describe("wall_tps"), "rows": rows}
with open(f"{out}/{label}.json", "w") as handle:
    json.dump(summary, handle, indent=2)
print(json.dumps({k: summary[k] for k in ("label", "batch", "decode_tps",
                                          "wall_tps")}, indent=2))
PY
