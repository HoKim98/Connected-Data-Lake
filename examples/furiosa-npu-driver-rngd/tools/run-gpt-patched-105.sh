#!/usr/bin/env bash
set -Eeuo pipefail

work=/mnt/build/driver-latency-patched-gpt-vm
own_work=/mnt/build/driver-latency-idle-gpt-vm
bench=$work/benchmark
tool=$bench/bench-official-driver-105.py
host=/mnt/build/official-driver-host-gpt/bench-105-sameday-20260926
patched=$bench/patched-105
own=$own_work/benchmark/own-v3-105
module_sha=0d2ed5fbd0cd61abe78d235d6ebb7d6f69a3b939ab582faf5d25b9f471dca8da
request_sha=87724cad28769afdf585175d4d76d4e23633c04b1570638c2407e622a25f6ff4
tool_sha=667aa7b928e5ffc7bbfd6a21521e30811725a2121ec4c91ee9bb847b845ca357

preflight() {
  (cd "$work" && sha256sum -c SHA256SUMS)
  cmp "$work/one-token-request.json" "$host/request.json"
  cmp "$work/one-token-request.json" "$own_work/one-token-request.json"
  cmp "$work/vmlinuz-7.0.0-30-generic" "$own_work/vmlinuz-7.0.0-30-generic"
  for name in 9p.ko 9pnet.ko 9pnet_virtio.ko netfs.ko; do
    cmp "$work/stage/modules/$name" "$own_work/stage/modules/$name"
  done
  [[ $(sha256sum "$host/request.json" | cut -d ' ' -f 1) == "$request_sha" ]]
  [[ $(sha256sum "$work/root/modules/furiosa_rngd.ko" | cut -d ' ' -f 1) == "$module_sha" ]]
  [[ $(sha256sum "$tool" | cut -d ' ' -f 1) == "$tool_sha" ]]
  [[ ! -e "$work/trace/token-stop" ]]
  python3 - "$work" "$own_work" "$host" <<'PY'
import csv
import hashlib
from pathlib import Path
import sys

patched, own, host = map(Path, sys.argv[1:])
for relative in ('run-idle-gpt-vm.sh', 'root/init'):
    patched_bytes = (patched / relative).read_bytes().replace(str(patched).encode(), b'VM_WORK')
    own_bytes = (own / relative).read_bytes().replace(str(own).encode(), b'VM_WORK')
    assert patched_bytes == own_bytes, f'VM configuration differs: {relative}'
with (host / 'experiment_rows.csv').open(newline='') as source:
    host_rows = list(csv.DictReader(source))
with (own / 'benchmark/own-v3-105/experiment_rows.csv').open(newline='') as source:
    own_rows = list(csv.DictReader(source))
assert len(host_rows) == len(own_rows) == 105
for root, rows in ((host, host_rows), (own / 'benchmark/own-v3-105', own_rows)):
    assert [int(row['trial']) for row in rows] == list(range(1, 106))
    assert all(row['http_code'] == '200' and row['native_semantic_match'] == 'True' for row in rows)
    for row in rows:
        payload = (root / row['response_path']).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == row['response_sha256']
print('GPT_PATCHED_PREFLIGHT_OK: matching VM inputs and 105 responses per prior route verified')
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
      --route official_driver --deployment-scope guest_vm \
      --output "$patched"
    python3 "$tool" compare \
      --own-csv "$own/experiment_rows.csv" \
      --official-csv "$patched/experiment_rows.csv" \
      --output "$bench/own-v3-vs-patched-vm.json"
    ;;
  compare-vm)
    python3 "$tool" compare \
      --own-csv "$own/experiment_rows.csv" \
      --official-csv "$patched/experiment_rows.csv" \
      --output "$bench/own-v3-vs-patched-vm.json"
    ;;
  *)
    printf 'Usage: %s preflight|capture|compare-vm\n' "$0" >&2
    exit 2
    ;;
esac
