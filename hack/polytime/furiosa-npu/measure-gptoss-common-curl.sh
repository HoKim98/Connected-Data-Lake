#!/usr/bin/env bash
set -Eeuo pipefail

url=$1
output=$2
body=${3:-}
mkdir -p "$output"
if [[ -z $body ]]; then
  body=$output/request.json
  printf '%s\n' '{"model":"furiosa-ai/gpt-oss-120b","messages":[{"role":"user","content":"Hi"}],"max_tokens":1,"stream":false}' >"$body"
fi
test -r "$body"
cp "$body" "$output/request-used.json"
printf 'request,http_code,total_s,first_byte_s,bytes,response_sha256\n' >"$output/curl.csv"
for request in 1 2 3; do
  response="$output/response-$request.json"
  metrics=$(curl --silent --show-error --fail \
    --max-time "${GPTOSS_CURL_TIMEOUT:-600}" \
    -H 'Content-Type: application/json' \
    --data-binary @"$output/request-used.json" \
    "$url" --output "$response" \
    --write-out '%{http_code},%{time_total},%{time_starttransfer},%{size_download}')
  fingerprint=$(sha256sum "$response")
  printf '%s,%s,%s\n' "$request" "$metrics" "${fingerprint%% *}" \
    >>"$output/curl.csv"
  printf 'GPTOSS_CURL request=%s %s sha256=%s\n' \
    "$request" "$metrics" "${fingerprint%% *}"
done
