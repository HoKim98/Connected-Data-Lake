#!/usr/bin/env bash
set -Eeuo pipefail

work=/mnt/build/polytime-qwen-aot-9e-vm
stage=$work/stage
url=http://127.0.0.1:18049/v1/chat/completions
out=$work/aot-http
mkdir -p "$out"
for attempt in {1..300}; do
  code=$(curl --silent --max-time 2 --output /dev/null --write-out '%{http_code}' \
    -H 'Content-Type: application/json' --data '{}' "$url" || true)
  if [[ $code == 400 ]]; then break; fi
  sleep 1
done
test "$code" == 400
curl --silent --show-error --fail --max-time 900 \
  -H 'Content-Type: application/json' \
  --data-binary @"$stage/request.json" "$url" \
  --output "$out/warmup.json" \
  --write-out 'WARMUP_HTTP=%{http_code} TOTAL=%{time_total} FIRST=%{time_starttransfer} BYTES=%{size_download}\n' \
  >"$out/warmup-timing.txt"
GPTOSS_CURL_TIMEOUT=600 bash "$stage/measure-common-curl.sh" \
  "$url" "$out/repeat" "$stage/request.json"
sha256sum "$out/repeat/curl.csv" "$out/repeat"/response-*.json
