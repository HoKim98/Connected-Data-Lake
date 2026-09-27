#!/usr/bin/env bash
set -Eeuo pipefail

# Run each transport in its own four-card VM. Run the second transport after
# the first VM has released all four cards; run-route appends to one CSV.
route=${1:?usage: run-gpt-v27-bench-105.sh direct|driver}
work_name=$(basename "$(dirname "$0")")
case "$work_name" in
  benchmark-gpt-*-sequential-105)
    inferred_tag=${work_name#benchmark-gpt-}
    inferred_tag=${inferred_tag%-sequential-105}
    ;;
  *) inferred_tag=v27 ;;
esac
run_tag=${GPT_BENCH_RUN_TAG:-$inferred_tag}
remote_work=/mnt/build/polytime-npu-work/benchmark-gpt-${run_tag}-sequential-105
requests=/mnt/build/polytime-npu-work/benchmark-gpt-template-105/requests
bench=$remote_work/bench.py
image_name=gpt-oss-120b.poly
host_name=wasm-direct
direct_stage=${GPT_BENCH_DIRECT_STAGE:-/mnt/build/polytime-gptoss-aot-direct-4card-vm/stage}
driver_stage=${GPT_BENCH_DRIVER_STAGE:-/mnt/build/polytime-gptoss-aot-own-4card-vm/stage}

cmp -s "$direct_stage/$image_name" "$driver_stage/$image_name"
cmp -s "$direct_stage/$host_name" "$driver_stage/$host_name"
printf 'GPT_BENCH_SAME_ARTIFACT image=%s host=%s\n' \
  "$(sha256sum "$direct_stage/$image_name" | cut -d ' ' -f 1)" \
  "$(sha256sum "$direct_stage/$host_name" | cut -d ' ' -f 1)"
test -r "$driver_stage/furiosa_rngd.ko"
printf 'GPT_BENCH_OWN_MODULE sha256=%s\n' \
  "$(sha256sum "$driver_stage/furiosa_rngd.ko" | cut -d ' ' -f 1)"

case "$route" in
  direct)
    stage=$direct_stage
    log=${GPT_BENCH_PE_LOG:-/mnt/build/polytime-gptoss-aot-direct-4card-vm/gateway-${run_tag}.log}
    url=${GPT_BENCH_URL:-http://127.0.0.1:18050/v1/chat/completions}
    ;;
  driver)
    stage=$driver_stage
    log=${GPT_BENCH_PE_LOG:-/mnt/build/polytime-gptoss-aot-own-4card-vm/gateway-${run_tag}.log}
    url=${GPT_BENCH_URL:-http://127.0.0.1:18053/v1/chat/completions}
    ;;
  *)
    printf 'usage: %s direct|driver\n' "$0" >&2
    exit 2
    ;;
esac

test -r "$bench"
test -r "$stage/$image_name"
test -r "$stage/$host_name"
test -r "$log"
test -r "$requests/warmup-001-$route.json"
test -r "$requests/sample-100-$route.json"

extra_args=()
if [[ ${GPT_BENCH_FIRST_ONLY:-0} == 1 ]]; then
  extra_args+=(--stop-after-first-warmup)
fi
if [[ ${GPT_BENCH_RESUME_ROUTE:-0} == 1 ]]; then
  extra_args+=(--resume-route)
fi
if [[ ${GPT_BENCH_STREAM_PROBE:-0} == 1 ]]; then
  extra_args+=(--stream-semantic-probe)
fi
if [[ ${GPT_BENCH_REQUIRE_TOKEN_IDS:-0} == 1 ]]; then
  extra_args+=(--require-token-ids)
fi

exec python3 -u "$bench" run-route \
  --model furiosa-ai/gpt-oss-120b \
  --route "$route" \
  --url "$url" \
  --image "$stage/$image_name" \
  --host "$stage/$host_name" \
  --request-dir "$requests" \
  --pe-log "$log" \
  --output "$remote_work" \
  --strict-request-gate \
  "${extra_args[@]}" \
  --warmup2-max-s "${GPT_BENCH_WARMUP2_MAX_S:-180}" \
  --timeout-s "${GPT_BENCH_TIMEOUT_S:-7200}"
