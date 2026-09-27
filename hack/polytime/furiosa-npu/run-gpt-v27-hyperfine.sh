#!/usr/bin/env bash
set -Eeuo pipefail

# Stage the recorder once. Run direct, then driver, with one persistent four-card
# VM per route. Analyze after both route blocks have completed.
action=${1:?usage: run-gpt-v27-hyperfine.sh stage|direct|driver|analyze|analyze-two}
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
samples=${GPT_BENCH_SAMPLES:-5}
warmups=${GPT_BENCH_WARMUPS:-1}
segment=${GPT_BENCH_SEGMENT:-1}
case "$segment" in
  1) first_route=direct ;;
  2) first_route=driver ;;
  *) printf 'GPT_BENCH_SEGMENT requires 1 or 2\n' >&2; exit 2 ;;
esac
first_route=${GPT_BENCH_FIRST_ROUTE:-$first_route}
run_tag=${GPT_BENCH_RUN_TAG:-v27}
remote_work=/mnt/build/polytime-npu-work/benchmark-gpt-${run_tag}-hyperfine-w${warmups}-n${samples}-segment${segment}
requests=/mnt/build/polytime-npu-work/benchmark-gpt-template-105/requests
script_dir=$(cd "$(dirname "$0")" && pwd)
repo_root=$(cd "$script_dir/../../.." && pwd)
local_output=$repo_root/examples/ai-inference/gpt-oss-120b/evidence/benchmark-hyperfine-${run_tag}-w${warmups}-n${samples}-segment${segment}

case "$action" in
  stage)
    direct_stage=${GPT_BENCH_DIRECT_STAGE:-/mnt/build/polytime-gptoss-aot-direct-4card-vm/stage}
    driver_stage=${GPT_BENCH_DRIVER_STAGE:-/mnt/build/polytime-gptoss-aot-own-4card-vm/stage}
    ssh -o BatchMode=yes "$remote" python3 - "$direct_stage" "$driver_stage" <<'PY'
import hashlib
import pathlib
import sys

direct, driver = (pathlib.Path(value) for value in sys.argv[1:3])
for name in ("gpt-oss-120b.poly", "wasm-direct"):
    hashes = [hashlib.sha256((stage / name).read_bytes()).hexdigest()
              for stage in (direct, driver)]
    if hashes[0] != hashes[1]:
        raise SystemExit(f"route artifact SHA differs: {name} {hashes}")
    print(f"GPT_BENCH_SAME_ARTIFACT {name} sha256={hashes[0]}")
PY
    ssh -o BatchMode=yes "$remote" "mkdir -p '$remote_work'"
    scp -q "$script_dir/bench-dual-npu-equivalence.py" "$remote:$remote_work/bench.py"
    scp -q "$script_dir/bench-hyperfine-http.py" "$remote:$remote_work/bench-hyperfine-http.py"
    ssh -o BatchMode=yes "$remote" \
      "python3 -m py_compile '$remote_work/bench.py' '$remote_work/bench-hyperfine-http.py'"
    ;;
  direct|driver)
    command -v hyperfine >/dev/null
    tool_version=$(hyperfine --version | tr ' ' '-')
    mkdir -p "$local_output"
    if [[ $action == direct ]]; then
      stage=${GPT_BENCH_DIRECT_STAGE:-/mnt/build/polytime-gptoss-aot-direct-4card-vm/stage}
      log=${GPT_BENCH_PE_LOG:-/mnt/build/polytime-gptoss-aot-direct-4card-vm/gateway-${run_tag}.log}
      url=${GPT_BENCH_URL:-http://127.0.0.1:18050/v1/chat/completions}
    else
      stage=${GPT_BENCH_DRIVER_STAGE:-/mnt/build/polytime-gptoss-aot-own-4card-vm/stage}
      log=${GPT_BENCH_PE_LOG:-/mnt/build/polytime-gptoss-aot-own-4card-vm/gateway-${run_tag}.log}
      url=${GPT_BENCH_URL:-http://127.0.0.1:18053/v1/chat/completions}
    fi
command="ssh -o BatchMode=yes $remote python3 $remote_work/bench-hyperfine-http.py once --bench-script $remote_work/bench.py --route $action --first-route $first_route --url $url --image $stage/gpt-oss-120b.poly --host $stage/wasm-direct --request-dir $requests --pe-log $log --output $remote_work --warmups $warmups --samples $samples --benchmark-tool $tool_version --timeout-s ${GPT_BENCH_TIMEOUT_S:-7200}"
    hyperfine --warmup "$warmups" --runs "$samples" --command-name "gpt-$action" \
      --export-json "$local_output/hyperfine-$action.json" "$command"
    scp -q "$remote:$remote_work/bench.csv" "$local_output/bench-partial.csv"
    scp -q "$remote:$remote_work/manifest.json" "$local_output/manifest.json"
    ;;
  analyze)
    mkdir -p "$local_output"
    scp -q "$remote:$remote_work/bench.csv" "$local_output/bench.csv"
    scp -q "$remote:$remote_work/manifest.json" "$local_output/manifest.json"
    python3 "$script_dir/bench-hyperfine-http.py" analyze \
      --bench-script "$script_dir/bench-dual-npu-equivalence.py" \
      --output "$local_output" --warmups "$warmups" --samples "$samples" \
      --look "$segment" \
      --direct-json "$local_output/hyperfine-direct.json" \
      --driver-json "$local_output/hyperfine-driver.json"
    ;;
  analyze-two)
    first_output=$repo_root/examples/ai-inference/gpt-oss-120b/evidence/benchmark-hyperfine-${run_tag}-w${warmups}-n${samples}-segment1
    python3 "$script_dir/bench-hyperfine-http.py" analyze-two \
      --bench-script "$script_dir/bench-dual-npu-equivalence.py" \
      --first-output "$first_output" --output "$local_output" \
      --warmups "$warmups" --samples "$samples"
    ;;
  *)
    printf 'usage: %s stage|direct|driver|analyze|analyze-two\n' "$0" >&2
    exit 2
    ;;
esac
