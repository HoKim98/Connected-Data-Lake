#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -euo pipefail

function usage() {
    cat >&2 <<'EOF'
Usage: s3-paper-campaign.sh ENGINE GATEWAY MODULE_DIRECTORY RUNTIME_IMAGE@sha256:DIGEST

Run one complete, unchanged hack/benchmark.sh S3 paper campaign. ENGINE is
`polyasm` or `wasmtime`. The caller supplies an already-built one-engine
gateway, the matching flat directory of eleven guest artifacts, and a pinned
container image with the benchmark's ordinary Linux command-line tools.

This command deliberately has no shortened mode. One invocation preserves the
script's 100 epochs x 28 cells x 99 second envelope (277200 seconds, about 77
hours). A fair engine comparison is two sequential invocations, Wasmtime and
PolyASM, on the same otherwise-idle host. Compare corresponding retained CDL
result files with the pinned Warp 1.3.0 `warp cmp WASMTIME POLYASM` command;
the existing validator supplies the shorter fail-closed 21-cell median gate.
EOF
    exit 64
}

if [ "$#" -ne 4 ]; then
    usage
fi

ENGINE="$1"
GATEWAY_SOURCE="$2"
MODULE_SOURCE="$3"
RUNTIME_IMAGE="$4"
S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST=1000000
S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST=1000000
S3_MAX_INPUT_BYTES_PER_REQUEST=67108864
S3_MAX_OUTPUT_BYTES_PER_REQUEST=67108864
S3_MAX_POLL_CALLS_PER_REQUEST=1000000

case "${ENGINE}" in
    polyasm)
        MODULE_EXTENSION=poly
        MODULE_MAGIC=POLY
        ENGINE_FEATURE=polyasm-engine
        ;;
    wasmtime)
        MODULE_EXTENSION=wasm
        MODULE_MAGIC=WASM
        ENGINE_FEATURE=gateway-wasmtime
        ;;
    *) usage ;;
esac

case "${RUNTIME_IMAGE}" in
    *@sha256:[0-9a-f][0-9a-f][0-9a-f]*) ;;
    *)
        echo 'Error: RUNTIME_IMAGE must be pinned by a sha256 digest.' >&2
        exit 64
        ;;
esac
if ! [[ "${RUNTIME_IMAGE##*@sha256:}" =~ ^[0-9a-f]{64}$ ]]; then
    echo 'Error: RUNTIME_IMAGE has a malformed sha256 digest.' >&2
    exit 64
fi

REQUIRED_COMMANDS=(
    awk
    cargo
    chmod
    cmp
    cp
    find
    ldd
    mkdir
    mktemp
    podman
    python3
    realpath
    rg
    sed
    sha256sum
)
MISSING_COMMANDS=()
for REQUIRED_COMMAND in "${REQUIRED_COMMANDS[@]}"; do
    if ! command -v "${REQUIRED_COMMAND}" >/dev/null 2>&1; then
        MISSING_COMMANDS+=("${REQUIRED_COMMAND}")
    fi
done
if [ "${#MISSING_COMMANDS[@]}" -ne 0 ]; then
    echo "Error: missing S3 paper adapter tools: ${MISSING_COMMANDS[*]}" >&2
    exit 127
fi

SCRIPT_DIRECTORY="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
REPOSITORY_ROOT="$(realpath "${SCRIPT_DIRECTORY}/../..")"
BENCHMARK_SOURCE="${REPOSITORY_ROOT}/hack/benchmark.sh"
if [ ! -f "${REPOSITORY_ROOT}/Cargo.toml" ] ||
    [ ! -f "${REPOSITORY_ROOT}/LANG.md" ] ||
    [ ! -f "${BENCHMARK_SOURCE}" ]; then
    echo 'Error: failed to locate the repository or protected benchmark.' >&2
    exit 1
fi

GATEWAY_SOURCE="$(realpath -e "${GATEWAY_SOURCE}")"
MODULE_SOURCE="$(realpath -e "${MODULE_SOURCE}")"
if [ ! -x "${GATEWAY_SOURCE}" ] || [ ! -d "${MODULE_SOURCE}" ]; then
    echo 'Error: the external gateway or module directory is invalid.' >&2
    exit 1
fi

# Both tools are immutable inputs. MinIO is extracted from this exact image;
# Warp is accepted only at the digest/version used by the protected script.
MINIO_IMAGE='quay.io/minio/minio@sha256:d249d1fb6966de4d8ad26c04754b545205ff15a62e4fd19ebd0f26fa5baacbc0'
MINIO_VERSION='RELEASE.2025-07-23T15-54-02Z'
WARP_VERSION='1.3.0 - 5e1fbce'
WARP_SHA256='1d00a5180e9f95463805b23a1e04daef15761b2906cf6f5ac4260413e32a96a3'
WARP_SOURCE="$(command -v warp || true)"
if [ -z "${WARP_SOURCE}" ]; then
    echo 'Error: pinned Warp 1.3.0 is not installed.' >&2
    exit 127
fi
WARP_SOURCE="$(realpath -e "${WARP_SOURCE}")"
if [ "$(sha256sum "${WARP_SOURCE}" | awk '{print $1}')" != "${WARP_SHA256}" ] ||
    [ "$("${WARP_SOURCE}" --version | sed 's/^warp version //')" != "${WARP_VERSION}" ]; then
    echo 'Error: the installed Warp binary does not match the pinned paper tool.' >&2
    exit 1
fi

if [ "$(podman info --format '{{.Host.Security.Rootless}}')" != true ]; then
    echo 'Error: the S3 paper campaign requires rootless Podman.' >&2
    exit 77
fi
for REQUIRED_IMAGE in "${RUNTIME_IMAGE}" "${MINIO_IMAGE}"; do
    if ! podman image exists "${REQUIRED_IMAGE}"; then
        echo "Error: pinned local image is missing (no implicit pull): ${REQUIRED_IMAGE}" >&2
        exit 77
    fi
done
RUNTIME_DIGEST="$(podman image inspect \
    --format '{{.Digest}}' "${RUNTIME_IMAGE}")"
if [ "${RUNTIME_DIGEST}" != "sha256:${RUNTIME_IMAGE##*@sha256:}" ]; then
    echo 'Error: the local benchmark image does not match its pinned digest.' >&2
    exit 1
fi

# Fail before staging unless the protected source still has its exact paper
# envelope and cwd-relative destructive paths. The latter are contained below.
python3 - "${BENCHMARK_SOURCE}" <<'PY'
from pathlib import Path
import re
import sys


source = Path(sys.argv[1]).read_text(encoding="utf-8")
required = (
    "'target/experiments/wasm-direct'",
    "'--watcher-dir' './target/experiments'",
    "rm -rf ./data/objects",
    "concurrent='20'",
    "duration='60'",
    "epochs='100'",
    "size='4096 16384 65536 262144 1048576 4194304 16777216'",
    'store=\'"minio" "cdl"\'',
)
missing = [value for value in required if value not in source]
if missing:
    raise SystemExit(
        "protected S3 benchmark envelope changed: " + ", ".join(missing)
    )
if len(re.findall(r"^\s*documents\+=", source, re.MULTILINE)) != 1:
    raise SystemExit("protected S3 document construction changed")
PY

CAMPAIGN_ROOT="$(mktemp -d "/tmp/polyasm-s3-paper.${ENGINE}.XXXXXXXXXX")"
STAGING_DIRECTORY="${CAMPAIGN_ROOT}/target/experiments"
TOOL_DIRECTORY="${CAMPAIGN_ROOT}/.tools"
SOURCE_HASH_BEFORE="${CAMPAIGN_ROOT}/benchmark-source.before.sha256"
SOURCE_HASH_AFTER="${CAMPAIGN_ROOT}/benchmark-source.after.sha256"
MINIO_CONTAINER=''
CAMPAIGN_CONTAINER="polyasm-s3-paper-${ENGINE}-${CAMPAIGN_ROOT##*.}"
mkdir -p \
    "${STAGING_DIRECTORY}" \
    "${TOOL_DIRECTORY}" \
    "${CAMPAIGN_ROOT}/.home" \
    "${CAMPAIGN_ROOT}/data/buckets/admin" \
    "${CAMPAIGN_ROOT}/data/kms" \
    "${CAMPAIGN_ROOT}/data/objects"
printf password >"${CAMPAIGN_ROOT}/data/kms/admin"
sha256sum "${BENCHMARK_SOURCE}" >"${SOURCE_HASH_BEFORE}"

function finish() {
    local STATUS="$?"
    trap - EXIT INT TERM
    if [ -n "${MINIO_CONTAINER}" ]; then
        podman rm --force "${MINIO_CONTAINER}" >/dev/null 2>&1 || true
    fi
    if podman container exists "${CAMPAIGN_CONTAINER}"; then
        podman rm --force "${CAMPAIGN_CONTAINER}" >/dev/null 2>&1 || true
    fi
    sha256sum "${BENCHMARK_SOURCE}" >"${SOURCE_HASH_AFTER}" || STATUS=1
    if ! cmp -s "${SOURCE_HASH_BEFORE}" "${SOURCE_HASH_AFTER}"; then
        echo 'Error: protected hack/benchmark.sh changed during the campaign.' >&2
        STATUS=1
    fi
    echo "S3 paper campaign retained at: ${CAMPAIGN_ROOT}" >&2
    exit "${STATUS}"
}
trap finish EXIT INT TERM

cp -- "${GATEWAY_SOURCE}" "${STAGING_DIRECTORY}/wasm-direct"
chmod 755 "${STAGING_DIRECTORY}/wasm-direct"
cp -- "${WARP_SOURCE}" "${TOOL_DIRECTORY}/warp"

EXPECTED_MODULES=(
    wasm_direct_service_s3_bucket_delete
    wasm_direct_service_s3_bucket_get
    wasm_direct_service_s3_bucket_head
    wasm_direct_service_s3_bucket_put
    wasm_direct_service_s3_object_delete
    wasm_direct_service_s3_object_get
    wasm_direct_service_s3_object_head
    wasm_direct_service_s3_object_post
    wasm_direct_service_s3_object_put
    wasm_direct_service_s3_root_get
    wasm_direct_service_s3_root_post
)
for MODULE in "${EXPECTED_MODULES[@]}"; do
    SOURCE="${MODULE_SOURCE}/${MODULE}.${MODULE_EXTENSION}"
    if [ ! -f "${SOURCE}" ]; then
        echo "Error: missing ${ENGINE} S3 module: ${SOURCE}" >&2
        exit 1
    fi
    cp -- "${SOURCE}" "${STAGING_DIRECTORY}/"
done

python3 - \
    "${STAGING_DIRECTORY}" \
    "${MODULE_EXTENSION}" \
    "${MODULE_MAGIC}" \
    "${EXPECTED_MODULES[@]}" <<'PY'
from pathlib import Path
import sys


directory = Path(sys.argv[1])
extension = sys.argv[2]
magic = {"POLY": b"POLY", "WASM": b"\0asm"}[sys.argv[3]]
expected = {f"{name}.{extension}" for name in sys.argv[4:]}
actual = {path.name for path in directory.glob(f"*.{extension}")}
if actual != expected:
    raise SystemExit(
        f"staged S3 inventory mismatch: expected={sorted(expected)!r}, "
        f"actual={sorted(actual)!r}"
    )
for name in sorted(expected):
    path = directory / name
    if path.stat().st_size <= 4 or path.read_bytes()[:4] != magic:
        raise SystemExit(f"invalid {extension} artifact: {path}")
other = list(directory.glob("*.wasm" if extension == "poly" else "*.poly"))
if other:
    raise SystemExit(f"opposite-engine artifacts were staged: {other!r}")
PY

# Audit the selected source dependency closure without building. A PolyASM
# campaign rejects every external Wasm runtime before its gateway can run.
cargo tree --locked --offline \
    --edges normal \
    --format 'POLYASM_PACKAGE {p}' \
    --no-dedupe \
    --prefix depth \
    --target all \
    --package wasm-direct \
    --no-default-features \
    --features "${ENGINE_FEATURE}" \
    >"${CAMPAIGN_ROOT}/${ENGINE}-cargo-tree.txt"
ldd "${STAGING_DIRECTORY}/wasm-direct" \
    >"${CAMPAIGN_ROOT}/${ENGINE}-gateway.ldd.txt" 2>&1 || true
if [ "${ENGINE}" = polyasm ]; then
    python3 "${SCRIPT_DIRECTORY}/audit_runtime_dependencies.py" \
        --label 'the PolyASM S3 paper gateway' \
        --mode tier-one \
        --root wasm-direct \
        --report "${CAMPAIGN_ROOT}/${ENGINE}-cargo-tree.txt"
    if rg -i \
        '(wasmtime|wasmer|wasmi|wamr|iwasm|wasm3|wasmedge|bpftime|libbpf|redbpf|solana[-_]rbpf|rbpf|ubpf|iverilog|verilator|vvp|ghdl|yosys)' \
            "${CAMPAIGN_ROOT}/${ENGINE}-gateway.ldd.txt"; then
        echo 'Error: the staged PolyASM gateway uses an external Wasm runtime.' >&2
        exit 1
    fi
elif [ "${ENGINE}" = wasmtime ]; then
    python3 "${SCRIPT_DIRECTORY}/audit_runtime_dependencies.py" \
        --label 'the Wasmtime S3 paper gateway' \
        --mode wasmtime-comparison \
        --root wasm-direct \
        --report "${CAMPAIGN_ROOT}/${ENGINE}-cargo-tree.txt"
    if rg -i \
        '(wasmer|wasmi|wamr|iwasm|wasm3|wasmedge|bpftime|libbpf|redbpf|solana[-_]rbpf|rbpf|ubpf|iverilog|verilator|vvp|ghdl|yosys|polyasm)' \
            "${CAMPAIGN_ROOT}/${ENGINE}-gateway.ldd.txt"; then
        echo 'Error: the staged Wasmtime gateway uses another execution runtime.' >&2
        exit 1
    fi
else
    echo "Error: unknown S3 paper engine: ${ENGINE}" >&2
    exit 64
fi

# Extract MinIO from the pinned image without running it or pulling anything.
MINIO_CONTAINER="$(podman create \
    --pull=never \
    --entrypoint /bin/true \
    "${MINIO_IMAGE}")"
podman cp "${MINIO_CONTAINER}:/usr/bin/minio" "${TOOL_DIRECTORY}/minio"
podman rm "${MINIO_CONTAINER}" >/dev/null
MINIO_CONTAINER=''
chmod 755 "${TOOL_DIRECTORY}/minio"

# The runtime image supplies only the ordinary shell/system tools. The actual
# MinIO, Warp, gateway, and guest artifacts are the pinned/staged inputs above.
podman run --rm \
    --pull=never \
    --network=none \
    --pid=private \
    --read-only \
    --security-opt=no-new-privileges \
    --cap-drop=all \
    --userns=keep-id \
    --volume "${TOOL_DIRECTORY}:/polyasm-tools:ro" \
    --volume "${STAGING_DIRECTORY}:/polyasm-stage:ro" \
    --entrypoint /usr/bin/env \
    "${RUNTIME_IMAGE}" \
    bash -euc '
        export PATH="/polyasm-tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        for tool in awk bash cat date grep head ip jq kill killall mkdir numactl pidstat realpath rm s3cmd sed seq sleep sync which; do
            command -v "${tool}" >/dev/null
        done
        for runtime in wasmtime wasmer wasmi wamr iwasm wasm3 wasmedge; do
            ! command -v "${runtime}" >/dev/null 2>&1
        done
        test "$(warp --version | sed "s/^warp version //")" = "1.3.0 - 5e1fbce"
        minio --version | grep -F "RELEASE.2025-07-23T15-54-02Z" >/dev/null
        /polyasm-stage/wasm-direct gateway --help >/dev/null
    '

cat >"${CAMPAIGN_ROOT}/campaign-manifest.txt" <<EOF
engine=${ENGINE}
estimated_seconds=277200
estimated_hours=77
protected_source_sha256=$(awk '{print $1}' "${SOURCE_HASH_BEFORE}")
gateway_sha256=$(sha256sum "${STAGING_DIRECTORY}/wasm-direct" | awk '{print $1}')
module_extension=${MODULE_EXTENSION}
module_count=${#EXPECTED_MODULES[@]}
staged_module_count=${#EXPECTED_MODULES[@]}
protected_multipart=false
expected_exercised_module_count=$((${#EXPECTED_MODULES[@]} - 1))
runtime_image=${RUNTIME_IMAGE}
minio_image=${MINIO_IMAGE}
minio_version=${MINIO_VERSION}
warp_version=${WARP_VERSION}
warp_sha256=${WARP_SHA256}
polyasm_max_heap_alloc_calls_per_request=${S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST}
polyasm_max_heap_dealloc_calls_per_request=${S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST}
polyasm_max_input_bytes_per_request=${S3_MAX_INPUT_BYTES_PER_REQUEST}
polyasm_max_output_bytes_per_request=${S3_MAX_OUTPUT_BYTES_PER_REQUEST}
polyasm_max_poll_calls_per_request=${S3_MAX_POLL_CALLS_PER_REQUEST}
EOF

echo 'Starting the unchanged S3 paper envelope: 277200 seconds (~77 hours).' >&2
echo 'The result directory is retained even if the campaign fails.' >&2

# The read-only bind is the original protected source, not a copied script.
# The private PID namespace contains killall; the un-published bridge network
# contains port 9000. All cwd-relative deletion is confined to CAMPAIGN_ROOT.
podman run --rm \
    --name "${CAMPAIGN_CONTAINER}" \
    --pull=never \
    --network=bridge \
    --pid=private \
    --ipc=private \
    --pids-limit=4096 \
    --read-only \
    --security-opt=no-new-privileges \
    --cap-drop=all \
    --userns=keep-id \
    --volume "${CAMPAIGN_ROOT}:/campaign:rw" \
    --volume "${BENCHMARK_SOURCE}:/polyasm-source/benchmark.sh:ro" \
    --workdir /campaign \
    --env AWS_ACCESS_KEY_ID=admin \
    --env AWS_SECRET_ACCESS_KEY=password \
    --env AWS_REGION=us-east-1 \
    --env BENCHMARK_BUCKET=warp-benchmark-bucket \
    --env BENCHMARK_PREFIX= \
    --env FS_LOCAL_ROOT=./data \
    --env HOME=/campaign/.home \
    --env PATH=/campaign/.tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    --env POLYASM_MAX_HEAP_ALLOC_CALLS_PER_REQUEST="${S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST}" \
    --env POLYASM_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST="${S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST}" \
    --env POLYASM_MAX_INPUT_BYTES_PER_REQUEST="${S3_MAX_INPUT_BYTES_PER_REQUEST}" \
    --env POLYASM_MAX_OUTPUT_BYTES_PER_REQUEST="${S3_MAX_OUTPUT_BYTES_PER_REQUEST}" \
    --env POLYASM_MAX_POLL_CALLS_PER_REQUEST="${S3_MAX_POLL_CALLS_PER_REQUEST}" \
    --entrypoint /usr/bin/env \
    "${RUNTIME_IMAGE}" \
    bash /polyasm-source/benchmark.sh \
    >"${CAMPAIGN_ROOT}/campaign.log" 2>&1

python3 - \
    "${CAMPAIGN_ROOT}" \
    "${ENGINE}" \
    "${EXPECTED_MODULES[@]}" <<'PY'
from pathlib import Path
import re
import sys


root = Path(sys.argv[1])
engine = sys.argv[2]
expected_artifacts = {f"{name}.poly" for name in sys.argv[3:]}
multipart_artifact = "wasm_direct_service_s3_object_post.poly"
if multipart_artifact not in expected_artifacts:
    raise SystemExit("the staged S3 service set lost its multipart artifact")
# The protected paper benchmark passes --disable-multipart.  Its per-cell
# evidence can therefore cover only routes that the unchanged benchmark can
# actually reach.  The direct validation lifecycle exercises object-post
# separately with POST ?uploads.
expected_exercised_artifacts = expected_artifacts - {multipart_artifact}
result_root = root / "benchmark" / "s3"
json_files = sorted(result_root.glob("*/*.json"))
cdl_logs = sorted(result_root.glob("*/cdl-*.log"))
minio_logs = sorted(result_root.glob("*/minio-*.log"))
if len(json_files) != 2800 or len(cdl_logs) != 1400 or len(minio_logs) != 1400:
    raise SystemExit(
        "incomplete unchanged S3 campaign: "
        f"json={len(json_files)}, cdl_logs={len(cdl_logs)}, "
        f"minio_logs={len(minio_logs)}"
    )
if any(path.stat().st_size == 0 for path in json_files):
    raise SystemExit("the unchanged S3 campaign produced an empty result")

pattern = re.compile(
    r"^POLYASM_WORK_EXECUTION workload=s3 artifact=([^ ]+) work_id=([0-9]+) "
    r"schema=selected-plan-v1 integrity=verified plan_optimal=true "
    r"selected_ebpf_kernel_completed=([0-9]+) "
    r"selected_ebpf_user_completed=([0-9]+) "
    r"selected_verilog_emulator_completed=([0-9]+) "
    r"selected_wasm_completed=([0-9]+) "
    r"candidate_ebpf_kernel_retained=([1-9][0-9]*) "
    r"candidate_ebpf_user_retained=([1-9][0-9]*) "
    r"candidate_verilog_emulator_retained=([1-9][0-9]*) "
    r"candidate_wasm_retained=([1-9][0-9]*)$",
    re.MULTILINE,
)
observed = set()
for path in cdl_logs:
    text = path.read_text(encoding="utf-8", errors="replace")
    if "POLYASM_WORK_EXECUTION_ERROR" in text:
        raise SystemExit(f"selected-plan execution integrity failed in {path}")
    records = pattern.findall(text)
    evidence_lines = [
        line
        for line in text.splitlines()
        if line.startswith("POLYASM_WORK_EXECUTION ")
    ]
    if len(evidence_lines) != len(records):
        raise SystemExit(f"malformed PolyASM artifact evidence in {path}")
    if any(sum(map(int, record[2:6])) == 0 for record in records):
        raise SystemExit(f"selected PolyASM plan completed no backend in {path}")
    if engine == "polyasm" and not records:
        raise SystemExit(f"missing actual PolyASM backend evidence in {path}")
    if engine == "wasmtime" and records:
        raise SystemExit(f"PolyASM evidence appeared in Wasmtime run {path}")
    artifacts = {record[0] for record in records}
    if engine == "polyasm" and not artifacts <= expected_exercised_artifacts:
        raise SystemExit(
            f"unexpected PolyASM artifact evidence in {path}: "
            f"allowed={sorted(expected_exercised_artifacts)!r}, "
            f"observed={sorted(artifacts)!r}"
        )
    if engine == "polyasm" and len(records) != len(artifacts):
        raise SystemExit(
            f"duplicate PolyASM artifact evidence in {path}: "
            f"records={len(records)}, artifacts={len(artifacts)}"
        )
    observed.update(artifacts)
if engine == "polyasm" and not observed:
    raise SystemExit("the S3 campaign produced no actual PolyASM backend evidence")
if engine == "polyasm" and observed != expected_exercised_artifacts:
    raise SystemExit(
        "incomplete exercised-route PolyASM artifact evidence: "
        f"expected={sorted(expected_exercised_artifacts)!r}, "
        f"observed={sorted(observed)!r}"
    )
(root / "backend-evidence.txt").write_text(
    f"engine={engine}\n"
    f"json_results={len(json_files)}\n"
    f"cdl_logs={len(cdl_logs)}\n"
    f"minio_logs={len(minio_logs)}\n"
    f"verified_artifacts={len(observed)}\n",
    encoding="utf-8",
)
PY

echo "Completed unchanged ${ENGINE} S3 paper campaign: ${CAMPAIGN_ROOT}"
