#!/usr/bin/env bash
set -Eeuo pipefail

# Invoke after the full self-generated FXB has been staged and its VM is serving.
# Usage: run-stage2-own-fxb-105.sh qwen|gpt EXPECTED_FXB_SHA256 OUTPUT_DIRECTORY [FRESH_OFFICIAL_VM_CAPTURE]
model=${1:?Usage: run-stage2-own-fxb-105.sh qwen|gpt EXPECTED_FXB_SHA256 OUTPUT_DIRECTORY [FRESH_OFFICIAL_VM_CAPTURE]}
expected_fxb_sha=${2:?Expected completed FXB SHA-256 required}
output=${3:?Fresh output directory required}
official_capture=${4:-}
[[ $expected_fxb_sha =~ ^[0-9a-f]{64}$ ]]
[[ ! -e $output ]]

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
bench=$repo/hack/polytime/furiosa-npu/bench-official-driver-105.py
selected=$repo/examples/furiosa-npu-driver-rngd/evidence/stage1-selected-20260926

case $model in
  qwen)
    port=${RNGD_STAGE2_HOST_PORT:-18127}
    vm_work=/mnt/build/polytime-stage2-own-qwen-fxb-vm
    vm_runner=$repo/hack/polytime/furiosa-npu/run-stage2-own-qwen-fxb-vm.sh
    reference=$selected/qwen-host68-v4a-cdev/official-same-vm-105
    expected_request_sha=9000700cfc2cc3d11eb7863cc53cd8d28da95665c422a9e28ec03ad8170e5f0b
    ;;
  gpt)
    port=18126
    vm_work=/mnt/build/polytime-stage2-own-gpt-fxb-vm
    vm_runner=$repo/hack/polytime/furiosa-npu/run-stage2-own-gpt-fxb-vm.sh
    reference=$selected/gpt-host70-v4/patched-official-same-vm-105
    expected_request_sha=87724cad28769afdf585175d4d76d4e23633c04b1570638c2407e622a25f6ff4
    ;;
  *) printf 'Select qwen or gpt.\n' >&2; exit 2 ;;
esac

[[ -r $bench && -r $vm_runner ]]
[[ -r $reference/request.json && -r $reference/responses/official_driver-001.json ]]
[[ $(sha256sum "$reference/request.json" | cut -d ' ' -f 1) == "$expected_request_sha" ]]
if [[ -n $official_capture ]]; then
  [[ -r $official_capture/experiment_rows.csv && -r $official_capture/manifest.json ]]
fi

fxb=$vm_work/model.fxb
remote_fxb_sha=$(ssh -o BatchMode=yes "$remote" "sha256sum '$fxb' | cut -d ' ' -f 1")
[[ $remote_fxb_sha == "$expected_fxb_sha" ]]
module_sha=$(ssh -o BatchMode=yes "$remote" \
  "sha256sum '$vm_work/root/modules/furiosa_rngd.ko' | cut -d ' ' -f 1")
[[ $module_sha =~ ^[0-9a-f]{64}$ ]]
ssh -o BatchMode=yes "$remote" \
  "curl --noproxy '*' --silent --show-error --fail --max-time 5 'http://127.0.0.1:$port/v1/models' --output /dev/null"
ssh -o BatchMode=yes "$remote" "test -s '$vm_work/trace/vm-identity.json'"

run_id=$(date -u +%Y%m%dT%H%M%SZ)-$$
remote_work=$vm_work/trace/bench/$run_id
ssh -o BatchMode=yes "$remote" "mkdir -p '$remote_work'"
scp -q -- "$bench" "$remote:$remote_work/bench.py"
scp -q -- "$reference/request.json" "$remote:$remote_work/request.json"
scp -q -- "$reference/responses/official_driver-001.json" "$remote:$remote_work/reference.json"

ssh -o BatchMode=yes -o ServerAliveInterval=30 "$remote" \
  "python3 '$remote_work/bench.py' capture \
    --url 'http://127.0.0.1:$port/v1/chat/completions' \
    --request '$remote_work/request.json' \
    --native-request '$remote_work/request.json' \
    --reference-response '$remote_work/reference.json' \
    --route own_driver --deployment-scope guest_vm \
    --server-executable /mnt/build/venvs/furiosa-llm-2026.4.0b7/bin/furiosa-llm \
    --server-vm-identity '$vm_work/trace/vm-identity.json' \
    --output '$remote_work/own-105' \
    >'$remote_work/capture.log' 2>&1"

mkdir -p "$output"
scp -qr -- "$remote:$remote_work/own-105" "$output/"
scp -q -- "$remote:$remote_work/capture.log" "$output/capture.log"
if [[ -n $official_capture ]]; then
  python3 "$bench" compare \
    --own-csv "$output/own-105/experiment_rows.csv" \
    --official-csv "$official_capture/experiment_rows.csv" \
    --output "$output/own-vs-official-same-vm.json"
fi

STAGE2_MODEL=$model STAGE2_EXPECTED_FXB_SHA=$expected_fxb_sha \
STAGE2_MODULE_SHA=$module_sha STAGE2_REMOTE=$remote \
STAGE2_VM_RUNNER=$vm_runner STAGE2_OFFICIAL_CAPTURE=$official_capture \
STAGE2_REFERENCE=$reference \
STAGE2_BENCH=$bench \
STAGE2_OUTPUT=$output STAGE2_REMOTE_WORK=$remote_work \
python3 - <<'PY'
import hashlib
import json
import os
from pathlib import Path

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

out = Path(os.environ['STAGE2_OUTPUT'])
official_capture = os.environ['STAGE2_OFFICIAL_CAPTURE']
data = {
    'model': os.environ['STAGE2_MODEL'],
    'fxb_sha256': os.environ['STAGE2_EXPECTED_FXB_SHA'],
    'owned_module_sha256': os.environ['STAGE2_MODULE_SHA'],
    'remote': os.environ['STAGE2_REMOTE'],
    'remote_capture_work': os.environ['STAGE2_REMOTE_WORK'],
    'vm_runner': os.environ['STAGE2_VM_RUNNER'],
    'benchmark_script_sha256': digest(os.environ['STAGE2_BENCH']),
    'own_csv_sha256': digest(out / 'own-105/experiment_rows.csv'),
    'historical_reference_only': os.environ['STAGE2_REFERENCE'],
    'official_same_vm_csv': str(Path(official_capture) / 'experiment_rows.csv') if official_capture else None,
    'official_same_vm_csv_sha256': digest(Path(official_capture) / 'experiment_rows.csv') if official_capture else None,
    'warmups_discarded': 5,
    'measured_requests': 100,
    'measurement_location': 'NPU-node host client to guest VM model server',
    'official_baselines_reused': False,
}
(out / 'provenance.json').write_text(json.dumps(data, indent=2) + '\n')
PY

printf 'STAGE2_OWN_FXB_105_COMPLETE model=%s output=%s\n' "$model" "$output"
