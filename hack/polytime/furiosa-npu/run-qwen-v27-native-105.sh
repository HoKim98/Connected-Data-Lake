#!/usr/bin/env bash
set -Eeuo pipefail

# Run the exact 48-token saved native request on two resident Qwen AOT routes.
work=${QWEN_NATIVE_BENCH_WORK:-/mnt/build/polytime-npu-work/benchmark-qwen-v27-native-105}
direct_stage=${QWEN_NATIVE_DIRECT_STAGE:-/mnt/build/polytime-qwen-aot-v27-direct-9e-vm/stage}
driver_stage=${QWEN_NATIVE_DRIVER_STAGE:-/mnt/build/polytime-qwen-aot-v27-own-e3-vm/stage}
requests=$work/requests
reference_request=$work/native-one-token-request.json
reference_response=$work/native-pair-001-driver.json
bench=${QWEN_NATIVE_BENCH_SCRIPT:-$work/bench.py}
direct_log=${QWEN_NATIVE_DIRECT_LOG:-/mnt/build/polytime-qwen-aot-v27-direct-9e-vm/gateway.log}
driver_log=${QWEN_NATIVE_DRIVER_LOG:-/mnt/build/polytime-qwen-aot-v27-own-e3-vm/gateway.log}

cmp -s "$direct_stage/wasm-direct" "$driver_stage/wasm-direct"
cmp -s "$direct_stage/qwen2.5-0.5b.poly" "$driver_stage/qwen2.5-0.5b.poly"
test -r "$driver_stage/furiosa_rngd.ko"
test -r "$reference_request"
test -r "$reference_response"
test -r "$requests/warmup-001-direct.json"
test -r "$requests/sample-100-driver.json"
test -r "$direct_log"
test -r "$driver_log"
printf 'QWEN_NATIVE_BENCH_ARTIFACT host=%s image=%s request=%s\n' \
  "$(sha256sum "$direct_stage/wasm-direct" | cut -d ' ' -f 1)" \
  "$(sha256sum "$direct_stage/qwen2.5-0.5b.poly" | cut -d ' ' -f 1)" \
  "$(sha256sum "$reference_request" | cut -d ' ' -f 1)"

exec python3 -u "$bench" run \
  --model furiosa-ai/Qwen2.5-0.5B-Instruct \
  --direct-url "${QWEN_NATIVE_DIRECT_URL:-http://127.0.0.1:18049/v1/chat/completions}" \
  --driver-url "${QWEN_NATIVE_DRIVER_URL:-http://127.0.0.1:18082/v1/chat/completions}" \
  --direct-image "$direct_stage/qwen2.5-0.5b.poly" \
  --driver-image "$driver_stage/qwen2.5-0.5b.poly" \
  --direct-host "$direct_stage/wasm-direct" \
  --driver-host "$driver_stage/wasm-direct" \
  --request-dir "$requests" \
  --direct-pe-log "$direct_log" \
  --driver-pe-log "$driver_log" \
  --native-reference-request "$reference_request" \
  --native-reference-response "$reference_response" \
  --output "$work/output" \
  --timeout-s "${QWEN_NATIVE_TIMEOUT_S:-3600}"
