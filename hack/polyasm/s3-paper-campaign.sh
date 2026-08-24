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

This command has no shortened mode. It executes the immutable source in 28
synchronized shards: all 100 epochs x 28 cells retain 60 seconds, concurrency
20, both stores, both operations, and all seven sizes. Use
`s3-paper-paired-campaign.sh` to run and compare both engines under one barrier.
EOF
    exit 64
}

if [ "$#" -ne 4 ] && [ "$#" -ne 8 ]; then
    usage
fi

ENGINE="$1"
GATEWAY_SOURCE="$2"
MODULE_SOURCE="$3"
RUNTIME_IMAGE="$4"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
PAIR_CONTROL=''
PAIRED=false
WORKER_OFFSET=0
GLOBAL_WORKERS=28
CAMPAIGN_PARENT=/tmp
if [ "$#" -eq 8 ]; then
    PAIRED=true
    PAIR_CONTROL="$5"
    WORKER_OFFSET="$6"
    GLOBAL_WORKERS="$7"
    CAMPAIGN_PARENT="$8"
    if ! [[ "${GLOBAL_WORKERS}" =~ ^56$ ]] ||
        ! [[ "${WORKER_OFFSET}" =~ ^(0|28)$ ]]; then
        echo 'Error: invalid paired S3 paper worker geometry.' >&2
        exit 64
    fi
fi
S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST=1000000
S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST=1000000
S3_MAX_INPUT_BYTES_PER_REQUEST=67108864
S3_MAX_OUTPUT_BYTES_PER_REQUEST=67108864
S3_MAX_POLL_CALLS_PER_REQUEST=1000000
S3_MAX_INSTRUCTIONS_PER_INVOCATION=100000000
S3_DEFAULT_EXPECTED_STATUS=200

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
    id
    ldd
    mkdir
    mktemp
    mv
    podman
    python3
    realpath
    rg
    sed
    sha256sum
    sort
    sudo
    wc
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
SEQUENCE_SHIM_SOURCE="${SCRIPT_DIRECTORY}/s3-paper-seq.sh"
DATE_SHIM_SOURCE="${SCRIPT_DIRECTORY}/s3-paper-date.sh"
SLEEP_SHIM_SOURCE="${SCRIPT_DIRECTORY}/s3-paper-sleep.sh"
CPU_MAP_TOOL="${SCRIPT_DIRECTORY}/s3-paper-cpu-map.py"
NUMACTL_SHIM_SOURCE="${SCRIPT_DIRECTORY}/s3-paper-numactl.sh"
BPF_PROBE_SOURCE="${SCRIPT_DIRECTORY}/s3-paper-bpf-probe.py"
SECCOMP_TOOL="${SCRIPT_DIRECTORY}/s3-paper-seccomp.py"
SYSTEM_SECCOMP=/usr/share/containers/seccomp.json
if [ ! -f "${REPOSITORY_ROOT}/Cargo.toml" ] ||
    [ ! -f "${REPOSITORY_ROOT}/LANG.md" ] ||
    [ ! -f "${BENCHMARK_SOURCE}" ] ||
    [ ! -f "${SEQUENCE_SHIM_SOURCE}" ] ||
    [ ! -f "${DATE_SHIM_SOURCE}" ] ||
    [ ! -f "${SLEEP_SHIM_SOURCE}" ] ||
    [ ! -f "${CPU_MAP_TOOL}" ] ||
    [ ! -f "${NUMACTL_SHIM_SOURCE}" ] ||
    [ ! -f "${BPF_PROBE_SOURCE}" ] ||
    [ ! -f "${SECCOMP_TOOL}" ] ||
    [ ! -f "${SYSTEM_SECCOMP}" ]; then
    echo 'Error: failed to locate the repository or protected benchmark.' >&2
    exit 1
fi

if [ -n "${PAIR_CONTROL}" ]; then
    if ! [[ "${WORKER_OFFSET}" =~ ^(0|28)$ ]] ||
        ! [[ "${GLOBAL_WORKERS}" =~ ^56$ ]]; then
        echo 'Error: malformed paired S3 paper worker geometry.' >&2
        exit 64
    fi
    PAIR_CONTROL_LEXICAL="$(realpath -s "${PAIR_CONTROL}")"
    PAIR_CONTROL="$(realpath -e "${PAIR_CONTROL}")"
    if [ "${PAIR_CONTROL}" != "${PAIR_CONTROL_LEXICAL}" ]; then
        echo 'Error: paired S3 paper control path must contain no symlink.' >&2
        exit 64
    fi
    if [ ! -d "${PAIR_CONTROL}" ] || [ -L "${PAIR_CONTROL}" ]; then
        echo 'Error: paired S3 paper control must be a plain directory.' >&2
        exit 64
    fi
    CAMPAIGN_PARENT_LEXICAL="$(realpath -s "${CAMPAIGN_PARENT}")"
    CAMPAIGN_PARENT="$(realpath -e "${CAMPAIGN_PARENT}")"
    if [ "${CAMPAIGN_PARENT}" != "${CAMPAIGN_PARENT_LEXICAL}" ] || \
        [ ! -d "${CAMPAIGN_PARENT}" ] || [ -L "${CAMPAIGN_PARENT}" ] || \
        [ ! -w "${CAMPAIGN_PARENT}" ]; then
        echo 'Error: paired S3 campaign parent must be one writable canonical directory.' >&2
        exit 64
    fi
fi

GATEWAY_RESOLVED="$(realpath -e "${GATEWAY_SOURCE}")"
MODULE_RESOLVED="$(realpath -e "${MODULE_SOURCE}")"
if [ "${GATEWAY_RESOLVED}" != "$(realpath -s "${GATEWAY_SOURCE}")" ] ||
    [ "${MODULE_RESOLVED}" != "$(realpath -s "${MODULE_SOURCE}")" ]; then
    echo 'Error: the gateway and module input paths must contain no symlink.' >&2
    exit 1
fi
GATEWAY_SOURCE="${GATEWAY_RESOLVED}"
MODULE_SOURCE="${MODULE_RESOLVED}"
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

ROOTLESS_PODMAN=(podman)
ROOTFUL_PODMAN=(sudo -n podman)
if [ "$("${ROOTLESS_PODMAN[@]}" info --format '{{.Host.Security.Rootless}}')" != true ]; then
    echo 'Error: the S3 paper tool extractor requires rootless Podman.' >&2
    exit 77
fi
if ! sudo -n true ||
    [ "$("${ROOTFUL_PODMAN[@]}" info --format '{{.Host.Security.Rootless}}')" != false ]; then
    echo 'Error: S3 workers require noninteractive rootful Podman.' >&2
    exit 77
fi
if ! "${ROOTFUL_PODMAN[@]}" image exists "${RUNTIME_IMAGE}"; then
    echo "Error: pinned rootful runtime image is missing: ${RUNTIME_IMAGE}" >&2
    exit 77
fi
if ! "${ROOTLESS_PODMAN[@]}" image exists "${MINIO_IMAGE}"; then
    echo "Error: pinned rootless MinIO image is missing: ${MINIO_IMAGE}" >&2
    exit 77
fi
RUNTIME_DIGEST="$("${ROOTFUL_PODMAN[@]}" image inspect \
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

CAMPAIGN_ROOT="$(mktemp -d "${CAMPAIGN_PARENT}/polyasm-s3-paper.${ENGINE}.XXXXXXXXXX")"
STAGING_DIRECTORY="${CAMPAIGN_ROOT}/target/experiments"
TOOL_DIRECTORY="${CAMPAIGN_ROOT}/.tools"
SHARD_DIRECTORY="${CAMPAIGN_ROOT}/.shards"
if [ -z "${PAIR_CONTROL}" ]; then
    PAIR_CONTROL="${CAMPAIGN_ROOT}/.shard-control"
fi
SOURCE_HASH_BEFORE="${CAMPAIGN_ROOT}/benchmark-source.before.sha256"
SOURCE_HASH_AFTER="${CAMPAIGN_ROOT}/benchmark-source.after.sha256"
HARNESS_HASH_BEFORE="${CAMPAIGN_ROOT}/paper-harness.before.sha256"
HARNESS_HASH_AFTER="${CAMPAIGN_ROOT}/paper-harness.after.sha256"
ARTIFACT_HASH_BEFORE="${CAMPAIGN_ROOT}/execution-artifacts.before.sha256"
ARTIFACT_HASH_AFTER="${CAMPAIGN_ROOT}/execution-artifacts.after.sha256"
SECCOMP_PROFILE="${CAMPAIGN_ROOT}/s3-worker-seccomp.json"
MINIO_CONTAINER=''
CAMPAIGN_CONTAINERS=()
CAMPAIGN_COMPLETE=false
mkdir -p \
    "${STAGING_DIRECTORY}" \
    "${TOOL_DIRECTORY}" \
    "${SHARD_DIRECTORY}" \
    "${PAIR_CONTROL}" \
    "${CAMPAIGN_ROOT}/.home" \
    "${CAMPAIGN_ROOT}/data/buckets/admin" \
    "${CAMPAIGN_ROOT}/data/kms" \
    "${CAMPAIGN_ROOT}/data/objects"
printf password >"${CAMPAIGN_ROOT}/data/kms/admin"
python3 "${SECCOMP_TOOL}" \
    --source "${SYSTEM_SECCOMP}" \
    --output "${SECCOMP_PROFILE}"
WORKER_SECURITY=(
    --userns=host
    --user "${HOST_UID}:${HOST_GID}"
    --cap-drop=all
    --cap-add=BPF
    --cap-add=NET_ADMIN
    --security-opt=no-new-privileges
    --security-opt="seccomp=${SECCOMP_PROFILE}"
)
sha256sum "${BENCHMARK_SOURCE}" >"${SOURCE_HASH_BEFORE}"
sha256sum \
    "${BASH_SOURCE[0]}" \
    "${SEQUENCE_SHIM_SOURCE}" \
    "${DATE_SHIM_SOURCE}" \
    "${SLEEP_SHIM_SOURCE}" \
    "${CPU_MAP_TOOL}" \
    "${NUMACTL_SHIM_SOURCE}" \
    "${BPF_PROBE_SOURCE}" \
    "${SECCOMP_TOOL}" \
    "${SECCOMP_PROFILE}" \
    >"${HARNESS_HASH_BEFORE}"

function finish() {
    local STATUS="$?"
    trap - EXIT INT TERM
    if [ -n "${MINIO_CONTAINER}" ]; then
        "${ROOTLESS_PODMAN[@]}" rm --force \
            "${MINIO_CONTAINER}" >/dev/null 2>&1 || true
    fi
    for CAMPAIGN_CONTAINER in "${CAMPAIGN_CONTAINERS[@]}"; do
        if "${ROOTFUL_PODMAN[@]}" container exists "${CAMPAIGN_CONTAINER}"; then
            "${ROOTFUL_PODMAN[@]}" rm --force \
                "${CAMPAIGN_CONTAINER}" >/dev/null 2>&1 || true
        fi
    done
    sha256sum "${BENCHMARK_SOURCE}" >"${SOURCE_HASH_AFTER}" || STATUS=1
    if ! cmp -s "${SOURCE_HASH_BEFORE}" "${SOURCE_HASH_AFTER}"; then
        echo 'Error: protected hack/benchmark.sh changed during the campaign.' >&2
        STATUS=1
    fi
    sha256sum \
        "${BASH_SOURCE[0]}" \
        "${SEQUENCE_SHIM_SOURCE}" \
        "${DATE_SHIM_SOURCE}" \
        "${SLEEP_SHIM_SOURCE}" \
        "${CPU_MAP_TOOL}" \
        "${NUMACTL_SHIM_SOURCE}" \
        "${BPF_PROBE_SOURCE}" \
        "${SECCOMP_TOOL}" \
        "${SECCOMP_PROFILE}" \
        >"${HARNESS_HASH_AFTER}" || STATUS=1
    if ! cmp -s "${HARNESS_HASH_BEFORE}" "${HARNESS_HASH_AFTER}"; then
        echo 'Error: the S3 paper harness changed during the campaign.' >&2
        STATUS=1
    fi
    if [ -f "${ARTIFACT_HASH_BEFORE}" ]; then
        sha256sum \
            "${STAGING_DIRECTORY}/wasm-direct" \
            "${STAGING_DIRECTORY}"/*."${MODULE_EXTENSION}" \
            >"${ARTIFACT_HASH_AFTER}" || STATUS=1
        if ! cmp -s "${ARTIFACT_HASH_BEFORE}" "${ARTIFACT_HASH_AFTER}"; then
            echo 'Error: the S3 execution artifacts changed during the campaign.' >&2
            STATUS=1
        fi
    fi
    if [ "${STATUS}" -eq 0 ] && [ "${CAMPAIGN_COMPLETE}" = true ]; then
        echo "Completed unchanged ${ENGINE} S3 paper campaign: ${CAMPAIGN_ROOT}"
    fi
    echo "S3 paper campaign retained at: ${CAMPAIGN_ROOT}" >&2
    exit "${STATUS}"
}
trap finish EXIT INT TERM

cp -- "${GATEWAY_SOURCE}" "${STAGING_DIRECTORY}/wasm-direct"
chmod 755 "${STAGING_DIRECTORY}/wasm-direct"
cp -- "${WARP_SOURCE}" "${TOOL_DIRECTORY}/warp"
cp -- "${SEQUENCE_SHIM_SOURCE}" "${TOOL_DIRECTORY}/seq"
cp -- "${DATE_SHIM_SOURCE}" "${TOOL_DIRECTORY}/date"
cp -- "${SLEEP_SHIM_SOURCE}" "${TOOL_DIRECTORY}/sleep"
cp -- "${BPF_PROBE_SOURCE}" "${TOOL_DIRECTORY}/s3-paper-bpf-probe.py"
chmod 444 "${TOOL_DIRECTORY}/s3-paper-bpf-probe.py"
chmod 755 \
    "${TOOL_DIRECTORY}/seq" \
    "${TOOL_DIRECTORY}/date" \
    "${TOOL_DIRECTORY}/sleep"
if [ "${GLOBAL_WORKERS}" -eq 56 ]; then
    cp -- "${NUMACTL_SHIM_SOURCE}" "${TOOL_DIRECTORY}/numactl"
    chmod 755 "${TOOL_DIRECTORY}/numactl"
fi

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
    if [ ! -f "${SOURCE}" ] || [ -L "${SOURCE}" ]; then
        echo "Error: S3 module is missing or symlinked: ${SOURCE}" >&2
        exit 1
    fi
    cp -- "${SOURCE}" "${STAGING_DIRECTORY}/"
done

if [ "${GLOBAL_WORKERS}" -eq 56 ]; then
    CPU_MAP="${PAIR_CONTROL}/cpu-map.tsv"
    python3 "${CPU_MAP_TOOL}" --verify "${CPU_MAP}" --workers 56
    CPU_MAP_SHA256="$(sha256sum "${CPU_MAP}" | awk '{print $1}')"
else
    CPU_MAP=''
    CPU_MAP_SHA256=none
fi

python3 - \
    "${GATEWAY_SOURCE}" \
    "${MODULE_SOURCE}" \
    "${STAGING_DIRECTORY}" \
    "${MODULE_EXTENSION}" \
    "${MODULE_MAGIC}" \
    "${EXPECTED_MODULES[@]}" <<'PY'
from pathlib import Path
import stat
import sys


gateway = Path(sys.argv[1])
source_directory = Path(sys.argv[2])
directory = Path(sys.argv[3])
extension = sys.argv[4]
magic = {"POLY": b"POLY", "WASM": b"\0asm"}[sys.argv[5]]
expected = {f"{name}.{extension}" for name in sys.argv[6:]}
input_identities = {}
for path in (gateway, *(source_directory / name for name in sorted(expected))):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise SystemExit(f"S3 paper input is not a single-link regular file: {path}")
    identity = (metadata.st_dev, metadata.st_ino)
    if identity in input_identities:
        raise SystemExit(
            f"S3 paper inputs alias one inode: {input_identities[identity]} and {path}"
        )
    input_identities[identity] = path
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
sha256sum \
    "${STAGING_DIRECTORY}/wasm-direct" \
    "${STAGING_DIRECTORY}"/*."${MODULE_EXTENSION}" \
    >"${ARTIFACT_HASH_BEFORE}"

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
        --repository-root "${REPOSITORY_ROOT}" \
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
        --repository-root "${REPOSITORY_ROOT}" \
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
MINIO_CONTAINER="$("${ROOTLESS_PODMAN[@]}" create \
    --pull=never \
    --entrypoint /bin/true \
    "${MINIO_IMAGE}")"
"${ROOTLESS_PODMAN[@]}" cp \
    "${MINIO_CONTAINER}:/usr/bin/minio" "${TOOL_DIRECTORY}/minio"
"${ROOTLESS_PODMAN[@]}" rm "${MINIO_CONTAINER}" >/dev/null
MINIO_CONTAINER=''
chmod 755 "${TOOL_DIRECTORY}/minio"

# The runtime image supplies only the ordinary shell/system tools. The actual
# MinIO, Warp, gateway, and guest artifacts are the pinned/staged inputs above.
CONTAINER_PREFLIGHT="${CAMPAIGN_ROOT}/container-preflight.txt"
"${ROOTFUL_PODMAN[@]}" run --rm \
    --pull=never \
    --network=none \
    --pid=private \
    --read-only \
    "${WORKER_SECURITY[@]}" \
    --volume "${TOOL_DIRECTORY}:/polyasm-tools:ro" \
    --volume "${STAGING_DIRECTORY}:/polyasm-stage:ro" \
    --entrypoint /usr/bin/env \
    "${RUNTIME_IMAGE}" \
    bash -euc '
        export PATH="/polyasm-tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        for tool in awk bash cat date grep head ip jq kill killall mkdir mv numactl pidstat realpath rm s3cmd sed seq sleep sync taskset which; do
            command -v "${tool}" >/dev/null
        done
        for runtime in wasmtime wasmer wasmi wamr iwasm wasm3 wasmedge; do
            ! command -v "${runtime}" >/dev/null 2>&1
        done
        test "$(warp --version | sed "s/^warp version //")" = "1.3.0 - 5e1fbce"
        minio --version | grep -F "RELEASE.2025-07-23T15-54-02Z" >/dev/null
        python3 /polyasm-tools/s3-paper-bpf-probe.py \
            --run --uid '"${HOST_UID}"' --gid '"${HOST_GID}"'
        /polyasm-stage/wasm-direct gateway --help >/dev/null
    ' >"${CONTAINER_PREFLIGHT}"
if [ "$(wc -l <"${CONTAINER_PREFLIGHT}")" -ne 1 ] ||
    ! rg -x \
        'polyasm-s3-bpf-probe-v1 uid=[1-9][0-9]* gid=[1-9][0-9]* caps=0000008000001000 no_new_privs=1 prog_load=pass prog_test_run=pass retval=0' \
        "${CONTAINER_PREFLIGHT}" >/dev/null; then
    echo 'Error: rootful S3 BPF sandbox preflight differs.' >&2
    exit 1
fi

cat >"${CAMPAIGN_ROOT}/campaign-manifest.txt" <<EOF
engine=${ENGINE}
sequential_estimated_seconds=277200
timed_measurement_seconds=168000
cell_shards=28
paired=${PAIRED}
worker_offset=${WORKER_OFFSET}
global_workers=${GLOBAL_WORKERS}
cpu_map_sha256=${CPU_MAP_SHA256}
cpu_allocation=paired-node0-smt-pools-v1
engine_deadline_seconds=7000
wall_target_seconds=7200
protected_source_sha256=$(awk '{print $1}' "${SOURCE_HASH_BEFORE}")
gateway_sha256=$(sha256sum "${STAGING_DIRECTORY}/wasm-direct" | awk '{print $1}')
module_extension=${MODULE_EXTENSION}
module_count=${#EXPECTED_MODULES[@]}
staged_module_count=${#EXPECTED_MODULES[@]}
protected_multipart=false
expected_exercised_module_count=$((${#EXPECTED_MODULES[@]} - 1))
runtime_image=${RUNTIME_IMAGE}
runtime_uid=${HOST_UID}
runtime_gid=${HOST_GID}
runtime_container_authority=rootful-podman-host-userns-v1
runtime_capabilities=CAP_BPF,CAP_NET_ADMIN
runtime_no_new_privileges=true
runtime_seccomp_source_sha256=$(sha256sum "${SYSTEM_SECCOMP}" | awk '{print $1}')
runtime_seccomp_profile_sha256=$(sha256sum "${SECCOMP_PROFILE}" | awk '{print $1}')
runtime_bpf_probe_sha256=$(sha256sum "${BPF_PROBE_SOURCE}" | awk '{print $1}')
runtime_bpf_probe=prog-load-and-test-run-pass
minio_image=${MINIO_IMAGE}
minio_version=${MINIO_VERSION}
warp_version=${WARP_VERSION}
warp_sha256=${WARP_SHA256}
polyasm_max_heap_alloc_calls_per_request=${S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST}
polyasm_max_heap_dealloc_calls_per_request=${S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST}
polyasm_max_input_bytes_per_request=${S3_MAX_INPUT_BYTES_PER_REQUEST}
polyasm_max_output_bytes_per_request=${S3_MAX_OUTPUT_BYTES_PER_REQUEST}
polyasm_max_poll_calls_per_request=${S3_MAX_POLL_CALLS_PER_REQUEST}
polyasm_default_expected_status=${S3_DEFAULT_EXPECTED_STATUS}
EOF

echo 'Starting 100 x 28 unchanged 60-second S3 paper cells in 28 shards.' >&2
echo 'The result directory is retained even if the campaign fails.' >&2

# Every worker executes the original read-only script. The `seq` shim selects
# one of its 28 documents; `date` forms a real-UTC epoch barrier, and `sleep`
# replaces fixed delay with process readiness. Warp's 60-second timed body and
# internal three-second preparation remain untouched.
SHARD_PIDS=()
declare -A SHARD_LIVE=()
for CELL in $(seq 0 27); do
    WORKER_ROOT="${SHARD_DIRECTORY}/worker-$(printf '%02d' "${CELL}")"
    mkdir -p \
        "${WORKER_ROOT}/.home" \
        "${WORKER_ROOT}/.polyasm-state" \
        "${WORKER_ROOT}/.tools" \
        "${WORKER_ROOT}/data/buckets/admin" \
        "${WORKER_ROOT}/data/kms" \
        "${WORKER_ROOT}/data/objects" \
        "${WORKER_ROOT}/target/experiments"
    printf password >"${WORKER_ROOT}/data/kms/admin"
    CAMPAIGN_CONTAINER="polyasm-s3-${ENGINE}-${CAMPAIGN_ROOT##*.}-${CELL}"
    CAMPAIGN_CONTAINERS+=("${CAMPAIGN_CONTAINER}")
    GLOBAL_WORKER=$((WORKER_OFFSET + CELL))
    WORKER_CPUSET=''
    if [ -n "${CPU_MAP}" ]; then
        WORKER_CPUSET="$(awk -F '\t' -v worker="${GLOBAL_WORKER}" \
            '$1 == worker { print $2 }' "${CPU_MAP}")"
        if [ -z "${WORKER_CPUSET}" ]; then
            echo "Error: S3 paper worker ${GLOBAL_WORKER} has no CPU identity." >&2
            exit 1
        fi
    fi
    "${ROOTFUL_PODMAN[@]}" run --rm \
        --name "${CAMPAIGN_CONTAINER}" \
        --pull=never \
        --network=bridge \
        --pid=private \
        --ipc=private \
        --pids-limit=4096 \
        --read-only \
        "${WORKER_SECURITY[@]}" \
        --volume "${WORKER_ROOT}:/campaign:rw" \
        --volume "${TOOL_DIRECTORY}:/campaign/.tools:ro" \
        --volume "${STAGING_DIRECTORY}:/campaign/target/experiments:ro" \
        --volume "${PAIR_CONTROL}:/polyasm-control:rw" \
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
        --env POLYASM_PAPER_CELL="${CELL}" \
        --env POLYASM_PAPER_CONTROL=/polyasm-control \
        --env POLYASM_PAPER_STATE=/campaign/.polyasm-state \
        --env POLYASM_PAPER_WORKER="${GLOBAL_WORKER}" \
        --env POLYASM_PAPER_WORKERS="${GLOBAL_WORKERS}" \
        --env POLYASM_PAPER_CPUSET="${WORKER_CPUSET}" \
        --env POLYASM_MAX_HEAP_ALLOC_CALLS_PER_REQUEST="${S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST}" \
        --env POLYASM_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST="${S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST}" \
        --env POLYASM_MAX_INPUT_BYTES_PER_REQUEST="${S3_MAX_INPUT_BYTES_PER_REQUEST}" \
        --env POLYASM_MAX_OUTPUT_BYTES_PER_REQUEST="${S3_MAX_OUTPUT_BYTES_PER_REQUEST}" \
        --env POLYASM_MAX_POLL_CALLS_PER_REQUEST="${S3_MAX_POLL_CALLS_PER_REQUEST}" \
        --env POLYASM_MAX_INSTRUCTIONS_PER_INVOCATION="${S3_MAX_INSTRUCTIONS_PER_INVOCATION}" \
        --env POLYASM_DEFAULT_EXPECTED_STATUS="${S3_DEFAULT_EXPECTED_STATUS}" \
        --entrypoint /usr/bin/env \
        "${RUNTIME_IMAGE}" \
        bash -euc '
            numactl -N 0 bash -c "grep Cpus_allowed_list /proc/self/status" \
                > /campaign/affinity.txt
            exec bash /polyasm-source/benchmark.sh
        ' \
        >"${WORKER_ROOT}/campaign.log" 2>&1 &
    SHARD_PID="$!"
    SHARD_PIDS+=("${SHARD_PID}")
    SHARD_LIVE["${SHARD_PID}"]=1
done
while [ "${#SHARD_LIVE[@]}" -ne 0 ]; do
    if wait -n -p FINISHED_SHARD "${!SHARD_LIVE[@]}"; then
        unset 'SHARD_LIVE['"${FINISHED_SHARD}"']'
    else
        echo "Error: an ${ENGINE} S3 paper shard failed." >&2
        kill "${!SHARD_LIVE[@]}" >/dev/null 2>&1 || true
        for SHARD_PID in "${!SHARD_LIVE[@]}"; do
            wait "${SHARD_PID}" >/dev/null 2>&1 || true
        done
        exit 1
    fi
done

mkdir -p "${CAMPAIGN_ROOT}/benchmark/s3"
for CELL in $(seq 0 27); do
    WORKER_ROOT="${SHARD_DIRECTORY}/worker-$(printf '%02d' "${CELL}")"
    mapfile -d '' -t WORKER_EPOCHS < <(find \
        "${WORKER_ROOT}/benchmark/s3" -mindepth 1 -maxdepth 1 \
        -type d -print0 | sort -z)
    if [ "${#WORKER_EPOCHS[@]}" -ne 100 ]; then
        echo "Error: S3 paper shard ${CELL} has ${#WORKER_EPOCHS[@]} epochs." >&2
        exit 1
    fi
    for WORKER_EPOCH in "${WORKER_EPOCHS[@]}"; do
        EPOCH_TARGET="${CAMPAIGN_ROOT}/benchmark/s3/${WORKER_EPOCH##*/}"
        mkdir -p "${EPOCH_TARGET}"
        while IFS= read -r -d '' EVIDENCE_FILE; do
            EVIDENCE_TARGET="${EPOCH_TARGET}/${EVIDENCE_FILE##*/}"
            if [ -e "${EVIDENCE_TARGET}" ]; then
                echo "Error: duplicate merged S3 paper cell: ${EVIDENCE_TARGET}" >&2
                exit 1
            fi
            mv -- "${EVIDENCE_FILE}" "${EVIDENCE_TARGET}"
        done < <(find "${WORKER_EPOCH}" -maxdepth 1 -type f -print0)
    done
    mapfile -d '' -t WORKER_RAW < <(find \
        "${WORKER_ROOT}" -maxdepth 1 -type f -name 'warp-*.csv.zst' -print0)
    if [ "${#WORKER_RAW[@]}" -ne 100 ]; then
        echo "Error: S3 paper shard ${CELL} has ${#WORKER_RAW[@]} raw archives." >&2
        exit 1
    fi
    if [ -n "${CPU_MAP}" ]; then
        read -r _ OBSERVED_CPUSET <"${WORKER_ROOT}/affinity.txt"
        EXPECTED_CPUSET="$(awk -F '\t' -v worker="$((WORKER_OFFSET + CELL))" \
            '$1 == worker { print $2 }' "${CPU_MAP}")"
        python3 "${CPU_MAP_TOOL}" --compare "${EXPECTED_CPUSET}" "${OBSERVED_CPUSET}"
    fi
    for RAW_FILE in "${WORKER_RAW[@]}"; do
        RAW_TARGET="${CAMPAIGN_ROOT}/warp-worker-$(printf '%02d' "${CELL}")-${RAW_FILE##*/}"
        if [ -e "${RAW_TARGET}" ]; then
            echo "Error: duplicate merged S3 paper raw archive: ${RAW_TARGET}" >&2
            exit 1
        fi
        mv -- "${RAW_FILE}" "${RAW_TARGET}"
    done
    mv -- "${WORKER_ROOT}/campaign.log" \
        "${CAMPAIGN_ROOT}/campaign-worker-$(printf '%02d' "${CELL}").log"
done

WARP_ANALYZER="${TOOL_DIRECTORY}/warp"
if [ "$(sha256sum "${WARP_ANALYZER}" | awk '{print $1}')" != "${WARP_SHA256}" ] ||
    [ "$("${WARP_ANALYZER}" --version | sed 's/^warp version //')" != "${WARP_VERSION}" ]; then
    echo 'Error: the staged Warp analyzer changed during the paper campaign.' >&2
    exit 1
fi

python3 - \
    "${CAMPAIGN_ROOT}" \
    "${ENGINE}" \
    "${WARP_ANALYZER}" \
    "${EXPECTED_MODULES[@]}" <<'PY'
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
import json
import re
import stat
import subprocess
import sys


root = Path(sys.argv[1])
engine = sys.argv[2]
warp = Path(sys.argv[3])
expected_artifacts = {f"{name}.poly" for name in sys.argv[4:]}
multipart_artifact = "wasm_direct_service_s3_object_post.poly"
if multipart_artifact not in expected_artifacts:
    raise SystemExit("the staged S3 service set lost its multipart artifact")
# The protected paper benchmark passes --disable-multipart.  Its per-cell
# evidence can therefore cover only routes that the unchanged benchmark can
# actually reach.  The direct validation lifecycle exercises object-post
# separately with POST ?uploads.
expected_exercised_artifacts = expected_artifacts - {multipart_artifact}
canonical_s3_work_id = "3036732459"
result_root = root / "benchmark" / "s3"
json_files = sorted(result_root.glob("*/*.json"))
cdl_logs = sorted(result_root.glob("*/cdl-*.log"))
minio_logs = sorted(result_root.glob("*/minio-*.log"))
raw_files = sorted(root.glob("warp-*.csv.zst"))
if (
    len(json_files) != 2800
    or len(cdl_logs) != 1400
    or len(minio_logs) != 1400
    or len(raw_files) != 2800
):
    raise SystemExit(
        "incomplete unchanged S3 campaign: "
        f"json={len(json_files)}, cdl_logs={len(cdl_logs)}, "
        f"minio_logs={len(minio_logs)}, raw={len(raw_files)}"
    )
evidence_files = [*json_files, *cdl_logs, *minio_logs, *raw_files]
evidence_directories = {
    root,
    root / "benchmark",
    result_root,
    *(path.parent for path in evidence_files),
}
for directory in evidence_directories:
    try:
        metadata = directory.lstat()
    except OSError as error:
        raise SystemExit(
            f"S3 paper evidence directory is inaccessible: {directory}: {error}"
        )
    if not stat.S_ISDIR(metadata.st_mode):
        raise SystemExit(
            f"S3 paper evidence directory is not a plain directory: {directory}"
        )
file_identities = {}
for path in evidence_files:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise SystemExit(f"S3 paper evidence file is inaccessible: {path}: {error}")
    if not stat.S_ISREG(metadata.st_mode):
        raise SystemExit(f"S3 paper evidence is not a regular file: {path}")
    if metadata.st_nlink != 1:
        raise SystemExit(f"S3 paper evidence has multiple links: {path}")
    identity = (metadata.st_dev, metadata.st_ino)
    if identity in file_identities:
        raise SystemExit(
            f"S3 paper evidence aliases one inode: {file_identities[identity]} and {path}"
        )
    file_identities[identity] = path
expected_results = {
    f"{storage}-{kind}-d60-c20-s{size}.json"
    for storage in ("cdl", "minio")
    for kind in ("get", "put")
    for size in (4096, 16384, 65536, 262144, 1048576, 4194304, 16777216)
}
expected_cdl_logs = {
    name.removesuffix(".json") + ".log"
    for name in expected_results
    if name.startswith("cdl-")
}
expected_minio_logs = {
    name.removesuffix(".json") + ".log"
    for name in expected_results
    if name.startswith("minio-")
}


def unique_object(pairs):
    value = {}
    for key, member in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = member
    return value


def parse_result(payload):
    value = json.loads(
        payload.decode("utf-8", errors="strict"),
        object_pairs_hook=unique_object,
    )
    if not isinstance(value, dict) or not value:
        raise ValueError("top-level JSON value is not a nonempty object")
    return value


try:
    parse_result(b'{"outer":{"value":1,"value":2}}')
except ValueError:
    pass
else:
    raise SystemExit("the S3 JSON parser accepted a recursive duplicate key")

def by_epoch(paths):
    epochs = {}
    for path in paths:
        epochs.setdefault(path.parent, set()).add(path.name)
    return epochs


result_epochs = by_epoch(json_files)
cdl_epochs = by_epoch(cdl_logs)
minio_epochs = by_epoch(minio_logs)
epoch_names = sorted(path.name for path in result_epochs)
if any(
    re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00", name)
    is None
    for name in epoch_names
):
    raise SystemExit("the S3 paper campaign has a noncanonical UTC epoch")
try:
    epoch_times = [
        datetime.strptime(name, "%Y-%m-%d-%H:%M:%S%z")
        for name in epoch_names
    ]
except ValueError as error:
    raise SystemExit(f"the S3 paper campaign has an invalid epoch: {error}")
if any(current >= following for current, following in zip(
    epoch_times, epoch_times[1:]
)):
    raise SystemExit("the S3 paper campaign epochs are not strictly ordered")
if (
    len(result_epochs) != 100
    or set(cdl_epochs) != set(result_epochs)
    or set(minio_epochs) != set(result_epochs)
    or any(results != expected_results for results in result_epochs.values())
    or any(logs != expected_cdl_logs for logs in cdl_epochs.values())
    or any(logs != expected_minio_logs for logs in minio_epochs.values())
):
    raise SystemExit("the S3 paper campaign lost an exact cell/log epoch")


def exact_epoch_artifact_coverage(coverage):
    return set(coverage) == set(result_epochs) and all(
        artifacts == expected_exercised_artifacts
        for artifacts in coverage.values()
    )


def has_canonical_work_id(value):
    return value == canonical_s3_work_id


if (
    not has_canonical_work_id("3036732459")
    or has_canonical_work_id("0")
    or has_canonical_work_id(str(3036732459 ^ 1))
):
    raise SystemExit("the S3 work-id controls are not exact")


expected_epoch_artifact_records = {
    (epoch, artifact)
    for epoch in result_epochs
    for artifact in expected_exercised_artifacts
}
if len(expected_epoch_artifact_records) != 1000:
    raise SystemExit("the S3 epoch/artifact positive control is not exact")


# A complete global union is insufficient: every epoch must independently
# exercise every reachable artifact.
missing_per_epoch = {
    epoch: set(expected_exercised_artifacts) for epoch in result_epochs
}
missing_per_epoch[sorted(missing_per_epoch, key=str)[0]].remove(
    sorted(expected_exercised_artifacts)[0]
)
if (
    set().union(*missing_per_epoch.values()) != expected_exercised_artifacts
    or exact_epoch_artifact_coverage(missing_per_epoch)
):
    raise SystemExit("the S3 epoch artifact negative control did not fail closed")
if any(path.stat().st_size == 0 for path in json_files):
    raise SystemExit("the unchanged S3 campaign produced an empty result")
parsed_results = {}
result_identities = {}
for path in json_files:
    try:
        result = parse_result(path.read_bytes())
    except (UnicodeDecodeError, ValueError) as error:
        raise SystemExit(f"invalid S3 result JSON {path}: {error}")
    identity = json.dumps(
        result, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    )
    if identity in result_identities:
        raise SystemExit(
            f"ambiguous duplicate Warp analysis: {result_identities[identity]} and {path}"
        )
    parsed_results[path] = result
    result_identities[identity] = path

def analyze_raw(path):
    analyzed = subprocess.run(
        [str(warp), "--no-color", "analyze", "--full", "--json", str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if analyzed.returncode != 0:
        raise SystemExit(
            f"pinned Warp rejected S3 raw archive {path}: "
            + analyzed.stderr.decode("utf-8", errors="strict").strip()
        )
    try:
        analysis = parse_result(analyzed.stdout)
    except (UnicodeDecodeError, ValueError) as error:
        raise SystemExit(f"invalid pinned Warp analysis for {path}: {error}")
    identity = json.dumps(
        analysis, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    )
    return path, identity


raw_result_pairs = {}
with ThreadPoolExecutor(max_workers=16) as pool:
    analyzed_raw = pool.map(analyze_raw, raw_files)
    for path, identity in analyzed_raw:
        result = result_identities.pop(identity, None)
        if result is None:
            raise SystemExit(f"S3 raw archive has no exact result object: {path}")
        raw_result_pairs[result] = path
if result_identities or set(raw_result_pairs) != set(json_files):
    raise SystemExit("the 2,800 Warp raw archives/results are not bijective")
epoch_indices = {name: index for index, name in enumerate(epoch_names)}
pair_rows = []
for result, raw in sorted(raw_result_pairs.items(), key=lambda item: str(item[0])):
    pair_rows.append(
        f"{epoch_indices[result.parent.name]}\t{result.name}\t"
        f"{result.relative_to(root)}\t{raw.relative_to(root)}"
    )
if len(pair_rows) != 2800 or len(set(pair_rows)) != 2800:
    raise SystemExit("the S3 raw/result pair map is not exact")
(root / "raw-result-map.tsv").write_text(
    "\n".join(pair_rows) + "\n", encoding="utf-8"
)

pattern = re.compile(
    r"^POLYASM_WORK_EXECUTION workload=s3 module=(?P<module>[^ ]+) "
    r"artifact=(?P<artifact>[0-9a-f]{64}) work_id=(?P<work_id>[0-9]+) "
    r"receipts=(?P<receipts>[^ ]+) schema=selected-plan-v7 integrity=verified "
    r"cell=(?P<cell>-|[a-z0-9-]{1,96}) method=(?P<method>[A-Z]+) "
    r"target=(?P<target>[^ ]+) status=(?P<status>[1-5][0-9]{2}) "
    r"response_bytes=(?P<response_bytes>0|[1-9][0-9]*) "
    r"response_sha256=(?P<response_sha256>[0-9a-f]{64}) "
    r"plan_optimal=true "
    r"selected_lane_ebpf_kernel_completed=(?P<lane_kernel>[0-9]+) "
    r"selected_lane_ebpf_user_completed=(?P<lane_user>[0-9]+) "
    r"selected_lane_verilog_emulator_completed=(?P<lane_verilog>[0-9]+) "
    r"selected_lane_wasm_completed=(?P<lane_wasm>[0-9]+) "
    r"selected_lane_native_completed=(?P<lane_native>[0-9]+) "
    r"actual_engine_kernel_ebpf_completed=(?P<engine_kernel_ebpf>[0-9]+) "
    r"actual_engine_kernel_xdp_completed=(?P<engine_kernel_xdp>[0-9]+) "
    r"actual_engine_user_ebpf_completed=(?P<engine_user>[0-9]+) "
    r"actual_engine_verilog_emulator_completed=(?P<engine_verilog>[0-9]+) "
    r"actual_engine_internal_wasm_completed=(?P<engine_wasm>[0-9]+) "
    r"actual_engine_polyasm_machine_completed=(?P<engine_polyasm>[0-9]+) "
    r"actual_engine_native_completed=(?P<engine_native>[0-9]+) "
    r"candidate_ebpf_kernel_retained=(?P<retained_kernel>[1-9][0-9]*) "
    r"candidate_ebpf_user_retained=(?P<retained_user>[1-9][0-9]*) "
    r"candidate_verilog_emulator_retained=(?P<retained_verilog>[1-9][0-9]*) "
    r"candidate_wasm_retained=(?P<retained_wasm>[1-9][0-9]*) "
    r"output_identity=(?P<output>bytes:[0-9a-f]{64}) "
    r"oracle_identity=(?P<oracle>bytes:[0-9a-f]{64})$",
    re.MULTILINE,
)
lane_fields = {
    "ebpf-kernel": "lane_kernel",
    "ebpf-user": "lane_user",
    "verilog-emulator": "lane_verilog",
    "wasm": "lane_wasm",
    "native": "lane_native",
}
engine_fields = {
    "kernel-ebpf": "engine_kernel_ebpf",
    "kernel-xdp": "engine_kernel_xdp",
    "user-ebpf": "engine_user",
    "verilog-emulator": "engine_verilog",
    "internal-wasm": "engine_wasm",
    "polyasm-machine": "engine_polyasm",
    "native": "engine_native",
}
direct_engines = {
    "kernel-ebpf": ("ebpf-kernel", "ebpf"),
    "kernel-xdp": ("ebpf-kernel", "xdp"),
    "user-ebpf": ("ebpf-user", "ebpf"),
    "verilog-emulator": (
        "verilog-emulator", "verilog-xilinx-zynq-7000-100mhz"
    ),
}
fallback_engines = {"internal-wasm", "polyasm-machine"}
native_targets = {"native-aarch64", "native-riscv64", "native-x86_64"}


def module_digest(data):
    mask = (1 << 64) - 1
    lanes = [
        0xcbf29ce484222325,
        0x84222325cbf29ce4,
        0x9e3779b97f4a7c15,
        0x517cc1b727220a95,
    ]
    for index, byte in enumerate(data):
        for lane in range(4):
            lanes[lane] ^= byte | (((index + lane) & mask) << 8)
            lanes[lane] &= mask
            lanes[lane] = (
                lanes[lane] * (0x100000001b3 + (lane << 1))
            ) & mask
            shift = 17 + lane
            lanes[lane] ^= (
                (lanes[lane] >> shift)
                | (lanes[lane] << (64 - shift))
            ) & mask
    for lane in range(4):
        shift = 11 + lane
        length = len(data) & mask
        lanes[lane] ^= (
            (length << shift) | (length >> (64 - shift))
        ) & mask
    return "".join(f"{value:016x}" for value in lanes)


def response_identity(status, response_bytes, response_sha256):
    descriptor = (
        f"status={status};bytes={response_bytes};sha256={response_sha256}"
    ).encode("ascii")
    return "bytes:" + module_digest(b"polyasm-output-v1:bytes" + descriptor)


expected_module_digests = {
    artifact: module_digest(
        (root / "target" / "experiments" / artifact).read_bytes()
    )
    for artifact in expected_exercised_artifacts
} if engine == "polyasm" else {}


def decode_log(payload):
    text = payload.decode("utf-8", errors="strict")
    if not text:
        raise ValueError("empty S3 paper log")
    return text


def execution_records(text):
    records = [match.groupdict() for match in pattern.finditer(text)]
    tagged = [
        line
        for line in text.splitlines()
        if "POLYASM_WORK_EXECUTION " in line
    ]
    if len(tagged) != len(records):
        raise ValueError("noncanonical S3 execution evidence tag")
    for record in records:
        entries = record["receipts"].split(",")
        lane_counts = {lane: 0 for lane in lane_fields}
        engine_counts = {engine: 0 for engine in engine_fields}
        epochs = set()
        for completion, entry in enumerate(entries):
            fields = entry.split(":")
            if len(fields) != 7:
                raise ValueError("malformed S3 selected receipt")
            lane, target, actual, invocation, epoch, region, occurrence = fields
            lane_target = (
                lane == "ebpf-kernel" and target in {"ebpf", "xdp"}
                or lane == "ebpf-user" and target == "ebpf"
                or lane == "verilog-emulator"
                and target == "verilog-xilinx-zynq-7000-100mhz"
                or lane == "wasm" and target == "wasm"
                or lane == "native" and target in native_targets
            )
            if not lane_target or actual not in engine_fields:
                raise ValueError("unknown S3 selected lane/target/engine")
            if actual in direct_engines and (lane, target) != direct_engines[actual]:
                raise ValueError("S3 direct engine pairing differs")
            if actual == "native" and (
                lane != "native" or target not in native_targets
            ):
                raise ValueError("S3 native engine pairing differs")
            if actual not in set(direct_engines) | fallback_engines | {"native"}:
                raise ValueError("S3 selected engine is unsupported")
            numeric = (invocation, epoch, region, occurrence)
            if any(not value.isdecimal() or value != str(int(value)) for value in numeric):
                raise ValueError("noncanonical S3 selected receipt number")
            if int(invocation) == 0 or int(epoch) == 0:
                raise ValueError("zero S3 invocation or epoch")
            if int(occurrence) != completion:
                raise ValueError("S3 completion occurrence is not contiguous")
            epochs.add(int(epoch))
            lane_counts[lane] += 1
            engine_counts[actual] += 1
        if not entries or entries == [""] or len(epochs) != 1:
            raise ValueError("S3 lane receipts span multiple plan epochs")
        declared_lanes = {
            lane: record[field] for lane, field in lane_fields.items()
        }
        declared_engines = {
            actual: record[field] for actual, field in engine_fields.items()
        }
        if any(
            not value.isdecimal() or value != str(int(value))
            for value in (*declared_lanes.values(), *declared_engines.values())
        ):
            raise ValueError("noncanonical S3 selected count")
        if (
            lane_counts != {lane: int(value) for lane, value in declared_lanes.items()}
            or engine_counts
            != {actual: int(value) for actual, value in declared_engines.items()}
            or sum(lane_counts.values()) != len(entries)
            or sum(engine_counts.values()) != len(entries)
        ):
            raise ValueError("S3 selected receipt count differs")
        if record["output"] != record["oracle"]:
            raise ValueError("S3 typed response differs from its oracle")
    return records


def unique_log_artifacts(records):
    artifacts = {record["module"] for record in records}
    if len(records) != len(artifacts):
        raise ValueError("duplicate PolyASM artifact evidence in one log")
    return artifacts


def merge_epoch_artifacts(records, epoch, artifacts):
    records.update((epoch, artifact) for artifact in artifacts)


control_receipts = (
    b"ebpf-kernel:ebpf:kernel-ebpf:1:1:0:0,"
    b"ebpf-user:ebpf:user-ebpf:2:1:0:1,"
    b"verilog-emulator:verilog-xilinx-zynq-7000-100mhz:"
    b"verilog-emulator:3:1:0:2,"
    b"wasm:wasm:polyasm-machine:4:1:0:3"
)
utf8_control = (
    b"POLYASM_WORK_EXECUTION workload=s3 module=control.poly artifact="
    + b"0" * 64
    + b" work_id=3036732459 receipts="
    + control_receipts
    + b" schema=selected-plan-v7 integrity=verified "
    b"cell=- method=GET target=/control "
    b"status=200 response_bytes=0 response_sha256="
    b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
    b"plan_optimal=true selected_lane_ebpf_kernel_completed=1 "
    b"selected_lane_ebpf_user_completed=1 "
    b"selected_lane_verilog_emulator_completed=1 "
    b"selected_lane_wasm_completed=1 selected_lane_native_completed=0 "
    b"actual_engine_kernel_ebpf_completed=1 "
    b"actual_engine_kernel_xdp_completed=0 actual_engine_user_ebpf_completed=1 "
    b"actual_engine_verilog_emulator_completed=1 "
    b"actual_engine_internal_wasm_completed=0 "
    b"actual_engine_polyasm_machine_completed=1 "
    b"actual_engine_native_completed=0 candidate_ebpf_kernel_retained=1 "
    b"candidate_ebpf_user_retained=1 candidate_verilog_emulator_retained=1 "
    b"candidate_wasm_retained=1 output_identity=bytes:"
    + b"0" * 64
    + b" oracle_identity=bytes:"
    + b"0" * 64
    + b"\n"
)
control_records = execution_records(decode_log(utf8_control))
if len(control_records) != 1:
    raise SystemExit("the S3 UTF-8 log positive control is not exact")
repeated_identity = utf8_control.replace(
    control_receipts,
    control_receipts + b",wasm:wasm:polyasm-machine:4:1:0:4",
).replace(
    b"selected_lane_wasm_completed=1",
    b"selected_lane_wasm_completed=2",
).replace(
    b"actual_engine_polyasm_machine_completed=1",
    b"actual_engine_polyasm_machine_completed=2",
)
if len(execution_records(decode_log(repeated_identity))) != 1:
    raise SystemExit("the S3 repeated base-identity positive control failed")
try:
    unique_log_artifacts([*control_records, *control_records])
except ValueError:
    pass
else:
    raise SystemExit("the S3 per-log duplicate negative control did not fail closed")
repeated_epoch_artifacts = set()
for _ in range(7):
    merge_epoch_artifacts(repeated_epoch_artifacts, "epoch", {"object_get.poly"})
    merge_epoch_artifacts(repeated_epoch_artifacts, "epoch", {"object_put.poly"})
if repeated_epoch_artifacts != {
    ("epoch", "object_get.poly"),
    ("epoch", "object_put.poly"),
}:
    raise SystemExit("the S3 cross-log union positive control is not exact")
forged_oracle = utf8_control.replace(
    b"oracle_identity=bytes:" + b"0" * 64,
    b"oracle_identity=bytes:" + b"0" * 63 + b"1",
)
try:
    execution_records(decode_log(forged_oracle))
except ValueError:
    pass
else:
    raise SystemExit("the S3 typed-oracle negative control did not fail closed")
if response_identity(
    "200", "4", "0" * 64
) == response_identity("200", "4", "0" * 63 + "1"):
    raise SystemExit("the S3 body-identity negative control is not exact")
negative_controls = {
    "old-schema": utf8_control.replace(b"selected-plan-v7", b"selected-plan-v6"),
    "garbage-prefix": b" " + utf8_control,
    "unknown-tag": utf8_control.replace(b"wasm:wasm:", b"unknown:wasm:"),
    "unknown-engine": utf8_control.replace(
        b"polyasm-machine:4:1:0:3", b"unknown-engine:4:1:0:3"
    ),
    "bad-pairing": utf8_control.replace(
        b"ebpf-kernel:ebpf:kernel-ebpf", b"ebpf-user:ebpf:kernel-ebpf"
    ),
    "zero-selected": utf8_control.replace(control_receipts, b"-"),
    "zero-retained": utf8_control.replace(
        b"candidate_wasm_retained=1", b"candidate_wasm_retained=0"
    ),
    "count-mismatch": utf8_control.replace(
        b"selected_lane_ebpf_kernel_completed=1",
        b"selected_lane_ebpf_kernel_completed=2",
    ),
    "occurrence-gap": utf8_control.replace(
        b"polyasm-machine:4:1:0:3", b"polyasm-machine:4:1:0:7"
    ),
    "wrong-type": utf8_control.replace(b"bytes:", b"u64:"),
}
for name, negative in negative_controls.items():
    try:
        execution_records(decode_log(negative))
    except ValueError:
        pass
    else:
        raise SystemExit(f"the S3 {name} negative control did not fail closed")
try:
    decode_log(utf8_control + b"\xff")
except UnicodeDecodeError:
    pass
else:
    raise SystemExit("the S3 UTF-8 log negative control did not fail closed")


for path in minio_logs:
    try:
        text = decode_log(path.read_bytes())
    except (UnicodeDecodeError, ValueError) as error:
        raise SystemExit(f"invalid S3 MinIO log {path}: {error}")
    if "POLYASM_WORK_EXECUTION " in text:
        raise SystemExit(f"PolyASM receipt appeared in MinIO cell {path}")


observed_by_epoch = {epoch: set() for epoch in result_epochs}
observed_epoch_artifact_records = set()
verified_cell_records = 0
for path in cdl_logs:
    try:
        text = decode_log(path.read_bytes())
        records = execution_records(text)
    except (UnicodeDecodeError, ValueError) as error:
        raise SystemExit(f"invalid UTF-8 S3 backend evidence in {path}: {error}")
    if "POLYASM_WORK_EXECUTION_ERROR" in text:
        raise SystemExit(f"selected-plan execution integrity failed in {path}")
    if any(not has_canonical_work_id(record["work_id"]) for record in records):
        raise SystemExit(f"noncanonical PolyASM S3 work id in {path}")
    if any(
        expected_module_digests.get(record["module"]) != record["artifact"]
        for record in records
    ):
        raise SystemExit(f"loaded PolyASM artifact digest differs in {path}")
    if engine == "polyasm" and not records:
        raise SystemExit(f"missing actual PolyASM backend evidence in {path}")
    if engine == "wasmtime" and records:
        raise SystemExit(f"PolyASM evidence appeared in Wasmtime run {path}")
    cell = re.fullmatch(
        r"cdl-(get|put)-d60-c20-s(4096|16384|65536|262144|1048576|4194304|16777216)\.log",
        path.name,
    )
    result_path = path.with_suffix(".json")
    if cell is None or result_path not in parsed_results or result_path not in raw_result_pairs:
        raise SystemExit(f"S3 CDL log/result/raw cell join changed in {path}")
    kind = cell.group(1)
    target_module = f"wasm_direct_service_s3_object_{kind}.poly"
    target_records = [
        record
        for record in records
        if record["module"] == target_module
        and record["cell"] == "-"
        and record["method"] == kind.upper()
        and record["target"].startswith("/warp-benchmark-bucket/")
    ]
    if engine == "polyasm" and len(target_records) != 1:
        raise SystemExit(
            f"S3 {kind} cell lacks one request-scoped target receipt in {path}"
        )
    if engine == "wasmtime" and target_records:
        raise SystemExit(f"PolyASM target receipt appeared in Wasmtime cell {path}")
    for record in target_records:
        if record["status"] != "200" or not record["output"].startswith("bytes:"):
            raise SystemExit(f"S3 {kind} target receipt lacks typed body output in {path}")
        if record["output"] != response_identity(
            record["status"], record["response_bytes"], record["response_sha256"]
        ):
            raise SystemExit(f"S3 {kind} target response identity differs in {path}")
        if kind == "put" and (
            record["response_bytes"] != "0"
            or record["response_sha256"]
            != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ):
            raise SystemExit(f"S3 PUT target response is not empty in {path}")
        if kind == "get" and int(record["response_bytes"]) != int(cell.group(2)):
            raise SystemExit(f"S3 GET target response size differs in {path}")
    verified_cell_records += len(target_records)
    try:
        artifacts = unique_log_artifacts(records)
    except ValueError as error:
        raise SystemExit(f"invalid PolyASM artifact evidence in {path}: {error}")
    if engine == "polyasm" and not artifacts <= expected_exercised_artifacts:
        raise SystemExit(
            f"unexpected PolyASM artifact evidence in {path}: "
            f"allowed={sorted(expected_exercised_artifacts)!r}, "
            f"observed={sorted(artifacts)!r}"
        )
    merge_epoch_artifacts(
        observed_epoch_artifact_records, path.parent, artifacts
    )
    observed_by_epoch[path.parent].update(artifacts)
observed = set().union(*observed_by_epoch.values())
if engine == "polyasm" and not observed:
    raise SystemExit("the S3 campaign produced no actual PolyASM backend evidence")
if engine == "polyasm" and not exact_epoch_artifact_coverage(observed_by_epoch):
    incomplete = {
        epoch.name: sorted(artifacts)
        for epoch, artifacts in observed_by_epoch.items()
        if artifacts != expected_exercised_artifacts
    }
    raise SystemExit(
        "incomplete per-epoch PolyASM artifact evidence: "
        f"expected={sorted(expected_exercised_artifacts)!r}, "
        f"epochs={incomplete!r}"
    )
verified_epochs = len(observed_by_epoch) if engine == "polyasm" else 0
verified_epoch_artifact_pairs = (
    len(observed_epoch_artifact_records)
    if engine == "polyasm"
    else 0
)
verified_work_id = int(canonical_s3_work_id) if engine == "polyasm" else 0
if engine == "polyasm" and (
    verified_epochs != 100
    or verified_cell_records != 1400
    or verified_epoch_artifact_pairs
    != 100 * len(expected_exercised_artifacts)
):
    raise SystemExit("the S3 backend evidence has a false epoch/pair count")
(root / "backend-evidence.txt").write_text(
    f"engine={engine}\n"
    f"json_results={len(json_files)}\n"
    f"cdl_logs={len(cdl_logs)}\n"
    f"minio_logs={len(minio_logs)}\n"
    f"raw_archives={len(raw_files)}\n"
    f"raw_result_pairs={len(raw_result_pairs)}\n"
    f"verified_cdl_cells={verified_cell_records}\n"
    f"verified_minio_cells_without_polyasm={len(minio_logs)}\n"
    f"verified_artifacts={len(observed)}\n"
    f"verified_epochs={verified_epochs}\n"
    f"verified_epoch_artifact_pairs={verified_epoch_artifact_pairs}\n"
    f"verified_work_id={verified_work_id}\n",
    encoding="utf-8",
)
PY

CAMPAIGN_COMPLETE=true
