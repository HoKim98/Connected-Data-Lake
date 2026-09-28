#!/usr/bin/env bash
set -Eeuo pipefail

work=/mnt/build/driver-latency-common-v11b-gpt-vm
patched=/mnt/build/driver-latency-patched-gpt-vm
bench=$work/benchmark
tool=$bench/bench-official-driver-105.py
host=/mnt/build/official-driver-host-gpt/bench-105-sameday-20260926
reference=$patched/benchmark/patched-105
own=$bench/own-v11b-105
module_sha=6f02d81d3b6c0c822d9c33fad46db94660828b156932ea29478c5651ce9c2bc5
request_sha=87724cad28769afdf585175d4d76d4e23633c04b1570638c2407e622a25f6ff4
tool_sha=667aa7b928e5ffc7bbfd6a21521e30811725a2121ec4c91ee9bb847b845ca357

preflight() {
  (cd "$work" && sha256sum -c SHA256SUMS)
  cmp "$work/one-token-request.json" "$host/request.json"
  cmp "$work/one-token-request.json" "$patched/one-token-request.json"
  cmp "$work/vmlinuz-7.0.0-30-generic" "$patched/vmlinuz-7.0.0-30-generic"
  for name in 9p.ko 9pnet.ko 9pnet_virtio.ko netfs.ko; do
    cmp "$work/stage/modules/$name" "$patched/stage/modules/$name"
  done
  [[ $(sha256sum "$host/request.json" | cut -d ' ' -f 1) == "$request_sha" ]]
  [[ $(sha256sum "$work/root/modules/furiosa_rngd.ko" | cut -d ' ' -f 1) == "$module_sha" ]]
  [[ $(sha256sum "$tool" | cut -d ' ' -f 1) == "$tool_sha" ]]
  [[ ! -e "$work/trace/token-stop" ]]
  python3 - "$work" "$patched" "$host" "$reference" <<'PY'
import csv
import hashlib
from pathlib import Path
import sys

work, patched, host, reference = map(Path, sys.argv[1:])
for name in ('run-idle-gpt-vm.sh', 'root/init'):
    left = (work / name).read_bytes().replace(str(work).encode(), b'VM_WORK')
    right = (patched / name).read_bytes().replace(str(patched).encode(), b'VM_WORK')
    assert left == right, f'VM configuration differs: {name}'
for root in (host, reference):
    with (root / 'experiment_rows.csv').open(newline='') as source:
        rows = list(csv.DictReader(source))
    assert len(rows) == 105
    assert [int(row['trial']) for row in rows] == list(range(1, 106))
    assert sum(row['phase'] == 'warmup' for row in rows) == 5
    for row in rows:
        assert row['http_code'] == '200' and row['native_semantic_match'] == 'True'
        payload = (root / row['response_path']).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == row['response_sha256']
print('GPT_V11B_PREFLIGHT_OK: same VM inputs and 105 original responses per reference')
PY
}

compare() {
  python3 "$tool" compare \
    --own-csv "$own/experiment_rows.csv" \
    --official-csv "$host/experiment_rows.csv" \
    --output "$bench/own-v11b-vs-official-host.json"
  python3 "$tool" compare \
    --own-csv "$own/experiment_rows.csv" \
    --official-csv "$reference/experiment_rows.csv" \
    --output "$bench/own-v11b-vs-patched-vm.json"
}

case ${1:-} in
  preflight) preflight ;;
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
    compare
    ;;
  compare) compare ;;
  *) printf 'Usage: %s preflight|capture|compare\n' "$0" >&2; exit 2 ;;
esac
