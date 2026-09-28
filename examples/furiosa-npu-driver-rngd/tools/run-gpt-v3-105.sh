#!/usr/bin/env bash
set -Eeuo pipefail

work=/mnt/build/driver-latency-idle-gpt-vm
bench=$work/benchmark
tool=$bench/bench-official-driver-105.py
host=/mnt/build/official-driver-host-gpt/bench-105-sameday-20260926
own=$bench/own-v3-105
module_sha=c524c395decc303fbf33f26628e0564cd6170542112e76d0ffea17d9fa702e39
request_sha=87724cad28769afdf585175d4d76d4e23633c04b1570638c2407e622a25f6ff4
tool_sha=667aa7b928e5ffc7bbfd6a21521e30811725a2121ec4c91ee9bb847b845ca357

preflight() {
  (cd "$work" && sha256sum -c SHA256SUMS)
  cmp "$work/one-token-request.json" "$host/request.json"
  [[ $(sha256sum "$host/request.json" | cut -d ' ' -f 1) == "$request_sha" ]]
  [[ $(sha256sum "$work/root/modules/furiosa_rngd.ko" | cut -d ' ' -f 1) == "$module_sha" ]]
  [[ $(sha256sum "$tool" | cut -d ' ' -f 1) == "$tool_sha" ]]
  [[ ! -e "$work/trace/token-stop" ]]
  python3 - "$host" <<'PY'
import csv
import hashlib
from pathlib import Path
import sys

root = Path(sys.argv[1])
with (root / 'experiment_rows.csv').open(newline='') as source:
    rows = list(csv.DictReader(source))
assert len(rows) == 105
assert [int(row['trial']) for row in rows] == list(range(1, 106))
assert sum(row['phase'] == 'warmup' for row in rows) == 5
for row in rows:
    assert row['http_code'] == '200' and row['native_semantic_match'] == 'True'
    payload = (root / row['response_path']).read_bytes()
    assert hashlib.sha256(payload).hexdigest() == row['response_sha256']
print('GPT_V3_PREFLIGHT_OK: 105 official host responses and original files verified')
PY
}

case ${1:-} in
  preflight)
    preflight
    ;;
  capture)
    preflight
    curl --fail --silent --show-error --max-time 3 \
      http://127.0.0.1:18096/v1/models >/dev/null
    python3 "$tool" capture \
      --url http://127.0.0.1:18096/v1/chat/completions \
      --request "$host/request.json" \
      --native-request "$work/one-token-request.json" \
      --native-response "$host/responses/official-001.json" \
      --route own_driver --deployment-scope guest_vm \
      --output "$own"
    python3 "$tool" compare \
      --own-csv "$own/experiment_rows.csv" \
      --official-csv "$host/experiment_rows.csv" \
      --output "$bench/own-v3-vs-official-host.json"
    ;;
  compare-host)
    python3 "$tool" compare \
      --own-csv "$own/experiment_rows.csv" \
      --official-csv "$host/experiment_rows.csv" \
      --output "$bench/own-v3-vs-official-host.json"
    ;;
  *)
    printf 'Usage: %s preflight|capture|compare-host\n' "$0" >&2
    exit 2
    ;;
esac
