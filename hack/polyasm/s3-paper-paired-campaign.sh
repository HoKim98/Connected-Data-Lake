#!/usr/bin/env bash
# Run the immutable Wasmtime and PolyASM S3 paper campaigns under one barrier.
set -euo pipefail

function usage() {
    cat >&2 <<'EOF'
Usage: s3-paper-paired-campaign.sh WASMTIME_GATEWAY WASM_MODULES POLYASM_GATEWAY POLY_MODULES RUNTIME_IMAGE@sha256:DIGEST RESULT_PARENT

Runs both 100 x 28 x 60-second campaigns concurrently in two disjoint node0
SMT pools, compares all 2,800 raw pairs, and retains the complete result under
the existing RESULT_PARENT directory.
EOF
    exit 64
}

if [ "$#" -ne 6 ]; then
    usage
fi

if [ "${POLYASM_S3_PAIRED_UNDER_DEADLINE:-}" != 1 ]; then
    exec timeout --signal=TERM --kill-after=60s 7200s \
        env POLYASM_S3_PAIRED_UNDER_DEADLINE=1 "${BASH_SOURCE[0]}" "$@"
fi
unset POLYASM_S3_PAIRED_UNDER_DEADLINE

SCRIPT_DIRECTORY="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
CAMPAIGN="${SCRIPT_DIRECTORY}/s3-paper-campaign.sh"
CPU_TOOL="${SCRIPT_DIRECTORY}/s3-paper-cpu-map.py"
COMPARATOR="${SCRIPT_DIRECTORY}/s3-paper-compare.py"
for REQUIRED in "${CAMPAIGN}" "${CPU_TOOL}" "${COMPARATOR}"; do
    if [ ! -f "${REQUIRED}" ] || [ -L "${REQUIRED}" ]; then
        echo "Error: paired S3 paper component is absent or linked: ${REQUIRED}" >&2
        exit 1
    fi
done
for REQUIRED_COMMAND in awk chmod cmp cp df env kill mktemp python3 realpath rm sha256sum timeout warp; do
    if ! command -v "${REQUIRED_COMMAND}" >/dev/null 2>&1; then
        echo "Error: missing paired S3 paper tool: ${REQUIRED_COMMAND}" >&2
        exit 127
    fi
done

RESULT_PARENT_LEXICAL="$(realpath -s "$6")"
RESULT_PARENT="$(realpath -e "$6")"
if [ "${RESULT_PARENT_LEXICAL}" != "${RESULT_PARENT}" ] || \
    [ ! -d "${RESULT_PARENT}" ] || [ -L "${RESULT_PARENT}" ] || \
    [ ! -w "${RESULT_PARENT}" ]; then
    echo 'Error: paired S3 result parent must be one writable canonical directory.' >&2
    exit 64
fi
AVAILABLE_BYTES="$(df -B1 --output=avail "${RESULT_PARENT}" | awk 'NR == 2 { print $1 }')"
if ! [[ "${AVAILABLE_BYTES}" =~ ^[1-9][0-9]*$ ]] || \
    [ "${AVAILABLE_BYTES}" -lt 2199023255552 ]; then
    echo 'Error: paired S3 result parent requires at least 2 TiB available.' >&2
    exit 77
fi

PAIR_ROOT="$(mktemp -d "${RESULT_PARENT}/polyasm-s3-paper-paired.XXXXXXXXXX")"
CONTROL="${PAIR_ROOT}/control"
mkdir -p "${CONTROL}"
CPU_MAP="${CONTROL}/cpu-map.tsv"
python3 "${CPU_TOOL}" --self-test
python3 "${CPU_TOOL}" --write "${CPU_MAP}" --workers 56
python3 "${COMPARATOR}" --self-test
WARP_SOURCE="$(realpath -e "$(command -v warp)")"
PAIR_WARP="${PAIR_ROOT}/warp"
cp -- "${WARP_SOURCE}" "${PAIR_WARP}"
chmod 555 "${PAIR_WARP}"

HARNESS_BEFORE="${PAIR_ROOT}/harness.before.sha256"
HARNESS_AFTER="${PAIR_ROOT}/harness.after.sha256"
sha256sum "${CAMPAIGN}" "${CPU_TOOL}" "${COMPARATOR}" "${BASH_SOURCE[0]}" \
    "${CPU_MAP}" "${PAIR_WARP}" \
    >"${HARNESS_BEFORE}"

WASMTIME_LOG="${PAIR_ROOT}/wasmtime-launch.log"
POLYASM_LOG="${PAIR_ROOT}/polyasm-launch.log"
COMPARISON_PENDING="${PAIR_ROOT}/comparison.pending"
CHILDREN=()
PAIR_COMPLETE=false
function finish() {
    local status="$?"
    trap - EXIT INT TERM
    if [ "${#CHILDREN[@]}" -ne 0 ]; then
        kill "${CHILDREN[@]}" >/dev/null 2>&1 || true
        for child in "${CHILDREN[@]}"; do
            wait "${child}" >/dev/null 2>&1 || true
        done
    fi
    if [ -e "${COMPARISON_PENDING}" ] || [ -L "${COMPARISON_PENDING}" ]; then
        rm -rf -- "${COMPARISON_PENDING}" || status=1
    fi
    sha256sum "${CAMPAIGN}" "${CPU_TOOL}" "${COMPARATOR}" "${BASH_SOURCE[0]}" \
        "${CPU_MAP}" "${PAIR_WARP}" \
        >"${HARNESS_AFTER}" || status=1
    if ! cmp -s "${HARNESS_BEFORE}" "${HARNESS_AFTER}"; then
        echo 'Error: paired S3 paper harness changed during execution.' >&2
        status=1
    fi
    if [ "${status}" -eq 0 ] && [ "${PAIR_COMPLETE}" = true ]; then
        echo "Completed paired S3 paper campaign: ${PAIR_ROOT}"
    fi
    echo "Paired S3 paper result retained at: ${PAIR_ROOT}" >&2
    exit "${status}"
}
trap finish EXIT INT TERM

timeout --signal=TERM --kill-after=10s 7000s \
    "${CAMPAIGN}" wasmtime "$1" "$2" "$5" "${CONTROL}" 0 56 "${PAIR_ROOT}" \
    >"${WASMTIME_LOG}" 2>&1 &
CHILDREN+=("$!")
timeout --signal=TERM --kill-after=10s 7000s \
    "${CAMPAIGN}" polyasm "$3" "$4" "$5" "${CONTROL}" 28 56 "${PAIR_ROOT}" \
    >"${POLYASM_LOG}" 2>&1 &
CHILDREN+=("$!")

FAILED=false
declare -A CHILD_LIVE=()
for child in "${CHILDREN[@]}"; do
    CHILD_LIVE["${child}"]=1
done
while [ "${#CHILD_LIVE[@]}" -ne 0 ]; do
    if wait -n -p FINISHED_CHILD "${!CHILD_LIVE[@]}"; then
        unset 'CHILD_LIVE['"${FINISHED_CHILD}"']'
    else
        FAILED=true
        kill "${!CHILD_LIVE[@]}" >/dev/null 2>&1 || true
        for child in "${!CHILD_LIVE[@]}"; do
            wait "${child}" >/dev/null 2>&1 || true
        done
        CHILD_LIVE=()
    fi
done
CHILDREN=()
if [ "${FAILED}" = true ]; then
    echo 'Error: one paired S3 paper engine failed or exceeded 7,000 seconds.' >&2
    exit 1
fi

function campaign_root() {
    local label="$1"
    local report="$2"
    local prefix="Completed unchanged ${label} S3 paper campaign: "
    local lexical
    local resolved
    mapfile -t rows < <(sed -n "s|^${prefix}||p" "${report}")
    if [ "${#rows[@]}" -ne 1 ]; then
        echo "Error: ${label} campaign omitted its unique completion root." >&2
        exit 1
    fi
    lexical="$(realpath -s "${rows[0]}")"
    resolved="$(realpath -e "${rows[0]}")"
    if [ "${lexical}" != "${resolved}" ] || [ ! -d "${resolved}" ] || \
        [ -L "${resolved}" ]; then
        echo "Error: ${label} campaign root is not a plain canonical directory." >&2
        exit 1
    fi
    printf '%s\n' "${resolved}"
}

WASMTIME_ROOT="$(campaign_root wasmtime "${WASMTIME_LOG}")"
POLYASM_ROOT="$(campaign_root polyasm "${POLYASM_LOG}")"
python3 "${COMPARATOR}" \
    --cpu-map "${CPU_MAP}" \
    --warp "${PAIR_WARP}" \
    --output "${PAIR_ROOT}/comparison" \
    "${WASMTIME_ROOT}" "${POLYASM_ROOT}"

PAIR_COMPLETE=true
