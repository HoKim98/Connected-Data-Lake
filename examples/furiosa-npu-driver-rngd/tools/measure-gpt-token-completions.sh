#!/usr/bin/env bash
set -Eeuo pipefail

request=${1:?usage: measure-gpt-token-completions.sh REQUEST_JSON OUTPUT_DIR [ENDPOINT]}
output_dir=${2:?usage: measure-gpt-token-completions.sh REQUEST_JSON OUTPUT_DIR [ENDPOINT]}
endpoint=${3:-http://127.0.0.1:18083/v1/completions}
mkdir -p "$output_dir"
cp "$request" "$output_dir/request.json"
request="$output_dir/request.json"
request_sha=$(sha256sum "$request" | cut -d ' ' -f 1)
printf 'phase,request_index,http_code,first_byte_s,total_s,response_bytes,response_sha256,request_sha256\n' >"$output_dir/curl.csv"

for index in 0 1 2 3; do
  if ((index == 0)); then
    phase=warmup
  else
    phase=measured
  fi
  response="$output_dir/response-$index.json"
  timing=$(curl --noproxy '*' --silent --show-error --max-time 600 \
    --request POST --header 'Content-Type: application/json' \
    --data-binary "@$request" --output "$response" \
    --write-out '%{http_code},%{time_starttransfer},%{time_total},%{size_download}' \
    "$endpoint")
  response_sha=$(sha256sum "$response" | cut -d ' ' -f 1)
  printf '%s,%s,%s,%s,%s\n' \
    "$phase" "$index" "$timing" "$response_sha" "$request_sha" >>"$output_dir/curl.csv"
done
