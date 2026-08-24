#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -euo pipefail

[ "$#" -eq 0 ]
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd -- "${ROOT}"
# `.env` is checked-in configuration, not caller input: every name below keeps
# its literal as the default, so the gate still runs with no arguments, an
# empty environment and no `.env` present.
if [ -f "${ROOT}/.env" ]; then . "${ROOT}/.env"; fi
export CARGO_INCREMENTAL="${POLYASM_VALIDATE_CARGO_INCREMENTAL:-0}"
TARGET="${POLYASM_VALIDATE_TARGET:-polyasm-unknown-unknown}"
TOOLCHAIN="${POLYASM_VALIDATE_TOOLCHAIN:-polyasm-stage1}"
SCRATCH="${POLYASM_VALIDATE_SCRATCH:-/tmp}"
STALE_GLOB="${POLYASM_VALIDATE_STALE_GLOB:-polyasm-validation.*}"
ROUTER_GLOB="${POLYASM_VALIDATE_ROUTER_GLOB:-s3-router-*}"
RUN_MODE="${POLYASM_VALIDATE_RUN_MODE:-700}"
# A sweep glob with no literal prefix would match every sibling it is run on.
case "${STALE_GLOB}" in [!A-Za-z0-9]*) exit 70 ;; esac
case "${ROUTER_GLOB}" in [!A-Za-z0-9]*) exit 70 ;; esac
MODULE_COUNT="${POLYASM_VALIDATE_MODULE_COUNT:-18}"
ENGINES="${POLYASM_VALIDATE_ENGINES:-ebpf interpreter wasm}"
HOST="${POLYASM_VALIDATE_HOST:-127.0.0.1}"
WORK_KINDS="${POLYASM_VALIDATE_WORK_KINDS:-bench-empty foo}"
EDMA_KIND="${POLYASM_VALIDATE_EDMA_KIND:-io-uring}"
STATUS_OK="${POLYASM_VALIDATE_STATUS_OK:-200}"
STATUS_NONE="${POLYASM_VALIDATE_STATUS_NO_CONTENT:-204}"
BENCH=(--warmup "${POLYASM_VALIDATE_HTTP_WARMUP:-1}"
    --samples "${POLYASM_VALIDATE_HTTP_SAMPLES:-3}")
ONCE=(--samples "${POLYASM_VALIDATE_ONE_SAMPLE:-1}")
LOG_PATTERN="${POLYASM_VALIDATE_LOG_PATTERN:-%5Ekeep%20}"

# Validation owns exactly one tree. `run` is this run's scratch and never
# survives; `native` and `guest` are Cargo caches, so a rerun is warm instead
# of cold. Every artifact a previous run left behind -- its scratch, its linked
# binaries and its uplifted modules -- is discarded before Cargo starts, so no
# stale module can satisfy `inventory` and storage never accumulates.
BUILD_ROOT="${POLYASM_VALIDATE_BUILD_ROOT:-${ROOT}/target}"
WORK="${POLYASM_VALIDATE_WORK:-${BUILD_ROOT}/polyasm-validation}"
# Everything below deletes under `${WORK}`, so widening it widens an `rm -rf`.
# Only a normalised absolute path two components deep is accepted: empty,
# relative, `/`, `//`, a trailing slash or any `..` exits 70 before any delete.
case "${WORK}" in */ | *//* | *'/../'* | */.. | *[][*?]*) exit 70 ;; esac
case "${WORK}" in /*/*) ;; *) exit 70 ;; esac
RUN="${WORK}/run"
export CARGO_TARGET_DIR="${WORK}/native"
STAGE1="${WORK}/guest"
NATIVE="${CARGO_TARGET_DIR}/production"
DEBUG="${CARGO_TARGET_DIR}/debug"
GUEST="${STAGE1}/${TARGET}/debug"
PROFILE="${STAGE1}/${TARGET}/production"
function discard() {
    local DIR
    for DIR in "$@"; do
        [ -n "${DIR}" ]
        [ "${DIR#"${WORK}/"}" != "${DIR}" ]
        case "${DIR}" in *'/../'* | */..) exit 70 ;; esac
        [ ! -d "${DIR}" ] || find "${DIR}" -mindepth 1 -maxdepth 1 -type f \
            -exec sudo -n rm -f -- {} +
    done
}
mkdir -p -- "${WORK}"
find "${SCRATCH}" -maxdepth 1 -type d -user "$(id -u)" \
    -name "${STALE_GLOB}" -exec rm -rf -- {} +
# A relocated build root strands the previous tree under its old parent, so
# the work basename is swept everywhere except at its configured path.
WORK_NAME="$(basename -- "${WORK}")"
for STALE in "${BUILD_ROOT}" "${ROOT}/target" "$(dirname -- "${WORK}")"; do
    [ ! -d "${STALE}" ] || find "${STALE}" -mindepth 1 -maxdepth 1 \
        \( -name "${STALE_GLOB}" -o -name "${ROUTER_GLOB}" \
        -o -name "${WORK_NAME}" \) ! -path "${WORK}" \
        -exec sudo -n rm -rf -- {} +
done
sudo -n rm -rf -- "${RUN}"
discard "${NATIVE}" "${DEBUG}" "${GUEST}" "${PROFILE}"
mkdir -m "${RUN_MODE}" "${RUN}"
GATEWAY_PID=''
PRODUCER_PID=''
function cleanup() {
    if [ -n "${PRODUCER_PID}" ]; then
        kill -TERM "${PRODUCER_PID}" 2>/dev/null || true
        wait "${PRODUCER_PID}" 2>/dev/null || true
    fi
    if [ -n "${GATEWAY_PID}" ]; then
        sudo -n kill -TERM -- "-${GATEWAY_PID}" 2>/dev/null || true
        wait "${GATEWAY_PID}" 2>/dev/null || true
    fi
    [ "${RUN}" = "${WORK}/run" ] || exit 70
    sudo -n rm -rf -- "${RUN}"
}
trap cleanup EXIT HUP INT TERM

declare -A BUILT EXECUTED TIMED
function module_key() {
    stat -c '%d:%i' -- "$1"
}
function built() {
    [ -f "$1" ] && [ -s "$1" ] && [ ! -L "$1" ]
    BUILT["$(module_key "$1")"]=1
}
function executed() {
    local KEY
    KEY="$(module_key "$1")"
    [ -n "${BUILT[$KEY]:-}" ]
    EXECUTED["${KEY}"]=1
}
function timed() {
    local KEY
    KEY="$(module_key "$1")"
    [ -n "${EXECUTED[$KEY]:-}" ]
    TIMED["${KEY}"]=1
}
function measured() {
    local MODULE="$1"
    shift
    local START STOP
    START="$(date +%s%N)"
    "$@"
    STOP="$(date +%s%N)"
    [ "${STOP}" -gt "${START}" ]
    printf 'measured\t%s\t%s\n' "${MODULE##*/}" "$((STOP - START))"
    executed "${MODULE}"
    timed "${MODULE}"
}
function inventory() {
    local KEY MODULE
    [ "${#BUILT[@]}" -eq "${MODULE_COUNT}" ]
    [ "${#BUILT[@]}" -eq "${#EXECUTED[@]}" ]
    [ "${#BUILT[@]}" -eq "${#TIMED[@]}" ]
    for KEY in "${!BUILT[@]}"; do
        [ -n "${EXECUTED[$KEY]:-}" ]
        [ -n "${TIMED[$KEY]:-}" ]
    done
    while IFS= read -r MODULE; do
        KEY="$(module_key "${MODULE}")"
        [ -n "${BUILT[$KEY]:-}" ]
        [ -n "${EXECUTED[$KEY]:-}" ]
        [ -n "${TIMED[$KEY]:-}" ]
    done < <(
        find "${RUN}" -type f -name '*.poly' -print
        find "${GUEST}" "${PROFILE}" -maxdepth 1 -type f -name '*.poly' -print
    )
}
function stop_gateway() {
    sudo -n kill -TERM -- "-${GATEWAY_PID}" 2>/dev/null || true
    wait "${GATEWAY_PID}" 2>/dev/null || true
    GATEWAY_PID=''
}
function wait_gateway() {
    local READY=0
    for _ in $(seq 1 "${POLYASM_VALIDATE_READY_TRIES:-120}"); do
        if exec 9<>"/dev/tcp/${HOST}/${PORT}" 2>/dev/null; then
            exec 9>&-
            READY=1
            break
        fi
        sleep "${POLYASM_VALIDATE_READY_SLEEP:-1}"
    done
    [ "${READY}" -eq 1 ]
}

[ "$(wc -l <"${BASH_SOURCE[0]}")" -le 400 ]
[ "$(wc -c <"${BASH_SOURCE[0]}")" -le 32768 ]
# The compiler, runtime and HTTP suites, `polytime` and the module it emits
# need no guest toolchain, so they open the run and report before any guest
# step can hold them up. Nothing else about them changes.
cargo test --locked -p polyasm-compiler --features cranelift,std
cargo test --locked -p polyasm-runtime \
    --features jit,linux-kernel,portable,std
cargo test --locked -p wasm-direct-http \
    --features std,serde-full,macros,tracing,runtime

cargo build --locked -p polyasm-cli --bin polytime \
    --features hosted,jit,pinned-memory
POLYTIME="${DEBUG}/polytime"
HELLO="${RUN}/hello.poly"
"${POLYTIME}" hello -o "${HELLO}"
built "${HELLO}"
for ENGINE in ${ENGINES}; do
    measured "${HELLO}" "${POLYTIME}" run "${HELLO}" --engine "${ENGINE}"
done

SCENARIOS=(
    wasm-direct-scenario-get-http-server
    wasm-direct-scenario-hello-ws
    wasm-direct-scenario-log-filter-http-server
    wasm-direct-scenario-log-filter-pipe
)
for SCENARIO in "${SCENARIOS[@]}"; do
    CARGO_TARGET_DIR="${STAGE1}" cargo "+${TOOLCHAIN}" check --locked \
        --no-default-features --target "${TARGET}" -p "${SCENARIO}"
done
for SCENARIO in \
    wasm-direct-scenario-hello-epipe \
    wasm-direct-scenario-hello-nvme \
    wasm-direct-scenario-log-filter-local
do
    CARGO_TARGET_DIR="${STAGE1}" cargo "+${TOOLCHAIN}" check --locked \
        -p "${SCENARIO}"
done
# Guest modules are functional inputs, not measurement hosts, so they build on
# the dev profile. Only `hello-world` stays on production: its jiff dependency
# fails the PolyASM endianness check at dev opt-level, so no dev-profile guest
# exists to run.
CARGO_TARGET_DIR="${STAGE1}" cargo "+${TOOLCHAIN}" build --locked \
    --target "${TARGET}" \
    -p polyasm-cargo-example \
    -p wasm-direct-scenario-get-http-server \
    -p wasm-direct-scenario-log-filter-http-server \
    -p demo-epipe-guest \
    -p indis26-lakehouse-q6-guest \
    -p wasm-direct-service-s3-root-get \
    -p wasm-direct-service-s3-root-post \
    -p wasm-direct-service-s3-bucket-delete \
    -p wasm-direct-service-s3-bucket-get \
    -p wasm-direct-service-s3-bucket-head \
    -p wasm-direct-service-s3-bucket-put \
    -p wasm-direct-service-s3-object-delete \
    -p wasm-direct-service-s3-object-get \
    -p wasm-direct-service-s3-object-head \
    -p wasm-direct-service-s3-object-post \
    -p wasm-direct-service-s3-object-put
CARGO_TARGET_DIR="${STAGE1}" cargo "+${TOOLCHAIN}" build --locked \
    --profile production --target "${TARGET}" -p hello-world
MODULE_NAMES=(
    polyasm_cargo_example
    wasm_direct_scenario_get_http_server
    wasm_direct_scenario_log_filter_http_server
    demo_epipe_guest
    indis26_lakehouse_q6_guest
    wasm_direct_service_s3_root_get wasm_direct_service_s3_root_post
    wasm_direct_service_s3_bucket_delete wasm_direct_service_s3_bucket_get
    wasm_direct_service_s3_bucket_head wasm_direct_service_s3_bucket_put
    wasm_direct_service_s3_object_delete wasm_direct_service_s3_object_get
    wasm_direct_service_s3_object_head wasm_direct_service_s3_object_post
    wasm_direct_service_s3_object_put
)
for NAME in "${MODULE_NAMES[@]}"; do built "${GUEST}/${NAME}.poly"; done
HELLO_GUEST="${PROFILE}/hello_world.poly"
built "${HELLO_GUEST}"

EXAMPLE="${GUEST}/polyasm_cargo_example.poly"
measured "${EXAMPLE}" "${POLYTIME}" run "${EXAMPLE}" --interpreter

cargo build --locked \
    -p hello-world-runner --no-default-features --features polyasm
HELLO_RUNNER="${DEBUG}/hello-world-runner"
for WORK_KIND in ${WORK_KINDS}; do
    measured "${HELLO_GUEST}" "${HELLO_RUNNER}" \
        --module "${HELLO_GUEST}" --work "${WORK_KIND}"
done

cargo build --locked --profile production \
    -p demo-cxl-guest-runner --bin cxl-guest-runner
cargo build --locked --profile production \
    -p polyasm-epipe-perf-runner --no-default-features --features polyasm
PRODUCER="${NATIVE}/cxl-guest-runner"
CONSUMER="${NATIVE}/polyasm-epipe-perf-runner"
EPIPE_GUEST="${GUEST}/demo_epipe_guest.poly"
EPIPE_SIZE="${POLYASM_VALIDATE_EPIPE_SIZE:-1048576}"
EPIPE_CHUNK_SIZE="${POLYASM_VALIDATE_EPIPE_CHUNK_SIZE:-512}"
EPIPE_CHUNK_BYTES="${POLYASM_VALIDATE_EPIPE_CHUNK_BYTES:-512}"
EPIPE_RING="${POLYASM_VALIDATE_EPIPE_RING_CAPACITY:-8}"
EPIPE_POOL="${POLYASM_VALIDATE_EPIPE_POOL_MIN_CHUNKS:-8}"
EPIPE_TIMEOUT="${POLYASM_VALIDATE_EPIPE_TIMEOUT_MS:-10000}"
EPIPE_FOLD="${POLYASM_VALIDATE_EPIPE_FOLD:-fnv}"
EPIPE_FOLD_VALUE="${POLYASM_VALIDATE_EPIPE_FOLD_VALUE:-11831194018420276491}"
EPIPE_EXPECTED="${POLYASM_VALIDATE_EPIPE_EXPECTED_BYTES:-5}"
EPIPE_CAPABILITY="${POLYASM_VALIDATE_EPIPE_CAPABILITY:-23}"
printf '%b' "${POLYASM_VALIDATE_EPIPE_INPUT:-hello}" >"${RUN}/epipe.input"
function run_epipe() {
    truncate -s "${EPIPE_SIZE}" "${RUN}/epipe.region"
    "${PRODUCER}" produce --input "${RUN}/epipe.input" \
        --path "${RUN}/epipe.region" --size "${EPIPE_SIZE}" \
        --chunk-size "${EPIPE_CHUNK_SIZE}" --ring-capacity "${EPIPE_RING}" \
        --pool-min-chunks "${EPIPE_POOL}" --timeout-ms "${EPIPE_TIMEOUT}" \
        --fold "${EPIPE_FOLD}" &
    PRODUCER_PID=$!
    "${CONSUMER}" --capability "${EPIPE_CAPABILITY}" \
        --chunk-bytes "${EPIPE_CHUNK_BYTES}" \
        --expected-bytes "${EPIPE_EXPECTED}" \
        --expected-fold-value "${EPIPE_FOLD_VALUE}" --fold "${EPIPE_FOLD}" \
        --module "${EPIPE_GUEST}" --pool-min-chunks "${EPIPE_POOL}" \
        --region "${RUN}/epipe.region" --region-bytes "${EPIPE_SIZE}" \
        --ring-capacity "${EPIPE_RING}" --timeout-ms "${EPIPE_TIMEOUT}"
    wait "${PRODUCER_PID}"
    PRODUCER_PID=''
}
measured "${EPIPE_GUEST}" run_epipe

cargo build --locked --profile production \
    -p indis26-lakehouse-q6-runner --no-default-features --features polyasm
Q6_RUNNER="${NATIVE}/indis26-lakehouse-q6-runner"
Q6_GUEST="${GUEST}/indis26_lakehouse_q6_guest.poly"
Q6_ROOT="${POLYASM_VALIDATE_Q6_ROOT:-/opt/datasets/indis26/data/lineitem}"
mapfile -t Q6_FILES < <(find "${Q6_ROOT}" -maxdepth 1 -type f \
    -name "${POLYASM_VALIDATE_Q6_GLOB:-*.parquet}" | sort)
[ "${#Q6_FILES[@]}" -eq "${POLYASM_VALIDATE_Q6_FILE_COUNT:-50}" ]
Q6_PATHS="$(printf '%s\n' "${Q6_FILES[@]}")"
measured "${Q6_GUEST}" "${Q6_RUNNER}" --kind polyasm \
    --module "${Q6_GUEST}" --path "${Q6_PATHS}" \
    --depth "${POLYASM_VALIDATE_Q6_DEPTH:-8}" \
    --warmup "${POLYASM_VALIDATE_Q6_WARMUP:-2}" \
    --samples "${POLYASM_VALIDATE_Q6_SAMPLES:-5}" \
    --expected-result "${POLYASM_VALIDATE_Q6_EXPECTED:-123304268884637}" \
    --edma-kind "${EDMA_KIND}" \
    --io-uring-capacity "${POLYASM_VALIDATE_Q6_URING_CAPACITY:-1024}"

GATEWAY="${RUN}/gateway"
CLIENT="${RUN}/client"
cargo build --locked --profile production -p wasm-direct --bin wasm-direct \
    --no-default-features --features polyasm-engine
ln -- "${NATIVE}/wasm-direct" "${GATEWAY}"
cargo build --locked --profile production -p wasm-direct --bin wasm-direct \
    --no-default-features --features bench-http
ln -- "${NATIVE}/wasm-direct" "${CLIENT}"
MODULES="${RUN}/modules"
WORKDIR="${RUN}/work"
S3_KEY="${POLYASM_VALIDATE_S3_ACCESS_KEY:-username}"
SECRET="${WORKDIR}/data/kms/${S3_KEY}"
mkdir -p "${MODULES}" "${WORKDIR}/data/buckets/${S3_KEY}" \
    "${WORKDIR}/data/kms" "${WORKDIR}/data/objects"
for NAME in "${MODULE_NAMES[@]:1:2}" "${MODULE_NAMES[@]:4}"; do
    ln "${GUEST}/${NAME}.poly" "${MODULES}/"
done
printf '%b' "${POLYASM_VALIDATE_S3_SECRET_KEY:-password}" >"${SECRET}"
printf '%b' "${POLYASM_VALIDATE_LOG_INPUT:-keep one\ndrop\nkeep two\n}" \
    >"${RUN}/log.input"
printf '%b' "${POLYASM_VALIDATE_LOG_OUTPUT:-keep one\nkeep two\n}" \
    >"${RUN}/log.output"
printf '%b' "${POLYASM_VALIDATE_OBJECT_BODY:-object payload\n}" >"${RUN}/object"
printf '%b' "${POLYASM_VALIDATE_DELETE_XML:-<Delete><Object><Key>second</Key></Object></Delete>}" \
    >"${RUN}/delete.xml"
PORT="$(( ${POLYASM_VALIDATE_PORT_BASE:-39000} \
    + $$ % ${POLYASM_VALIDATE_PORT_SPAN:-1000} ))"
(cd "${WORKDIR}" && exec setsid sudo -n "${GATEWAY}" gateway \
    --addr "${HOST}:${PORT}" \
    --max-local-threads "${POLYASM_VALIDATE_MAX_LOCAL_THREADS:-1}" \
    --watcher-dir "${MODULES}" --edma-kind "${EDMA_KIND}" \
    --polyasm-max-instructions-per-invocation "${POLYASM_VALIDATE_MAX_INSTRUCTIONS:-100000000}" \
    --polyasm-max-poll-calls-per-request "${POLYASM_VALIDATE_MAX_POLL_CALLS:-1000000}" \
    --polyasm-max-heap-alloc-calls-per-request "${POLYASM_VALIDATE_MAX_HEAP_ALLOC:-1000000}" \
    --polyasm-max-heap-dealloc-calls-per-request "${POLYASM_VALIDATE_MAX_HEAP_DEALLOC:-1000000}" \
    --polyasm-max-input-bytes-per-request "${POLYASM_VALIDATE_MAX_INPUT_BYTES:-67108864}" \
    --polyasm-max-output-bytes-per-request "${POLYASM_VALIDATE_MAX_OUTPUT_BYTES:-67108864}") \
    >"${RUN}/gateway.log" 2>&1 &
GATEWAY_PID=$!
wait_gateway
COMMON=(--addr "${HOST}:${PORT}" \
    --s3-access-key "${S3_KEY}" \
    --s3-secret-key-file "${SECRET}" \
    --s3-datetime "${POLYASM_VALIDATE_S3_DATETIME:-20260824T000000Z}" \
    --timeout-ms "${POLYASM_VALIDATE_S3_TIMEOUT_MS:-30000}")
function request() {
    local MODULE="$1"
    shift
    measured "${MODULE}" "${CLIENT}" bench-http "${COMMON[@]}" "$@"
}
request "${GUEST}/wasm_direct_scenario_get_http_server.poly" \
    --method GET --path "/scenario/get/wasm?path=${RUN}/object" \
    --expected-body "${RUN}/object" --expected-status "${STATUS_OK}" "${BENCH[@]}"
request "${GUEST}/wasm_direct_scenario_log_filter_http_server.poly" \
    --method POST --path "/scenario/log-filter/wasm?pattern=${LOG_PATTERN}" \
    --body "${RUN}/log.input" --expected-body "${RUN}/log.output" \
    --expected-status "${STATUS_OK}" "${BENCH[@]}"

S3_PREFIX="${GUEST}/wasm_direct_service_s3"
request "${S3_PREFIX}_root_get.poly" --method GET --path / \
    --expected-status "${STATUS_OK}" "${ONCE[@]}"
request "${S3_PREFIX}_bucket_put.poly" --method PUT --path /bucket \
    --expected-status "${STATUS_OK}" "${ONCE[@]}"
request "${S3_PREFIX}_bucket_head.poly" --method HEAD --path /bucket \
    --expected-status "${STATUS_OK}" "${ONCE[@]}"
request "${S3_PREFIX}_bucket_get.poly" --method GET --path /bucket \
    --expected-status "${STATUS_OK}" "${ONCE[@]}"
request "${S3_PREFIX}_object_put.poly" --method PUT --path /bucket/object \
    --body "${RUN}/object" --expected-status "${STATUS_OK}" "${BENCH[@]}"
request "${S3_PREFIX}_object_head.poly" --method HEAD --path /bucket/object \
    --expected-status "${STATUS_OK}" "${BENCH[@]}"
request "${S3_PREFIX}_object_get.poly" --method GET --path /bucket/object \
    --expected-body "${RUN}/object" --expected-status "${STATUS_OK}" "${BENCH[@]}"
request "${S3_PREFIX}_object_post.poly" --method POST --path '/bucket/second?uploads' \
    --body "${RUN}/object" --expected-status "${STATUS_OK}" "${ONCE[@]}"
request "${S3_PREFIX}_object_delete.poly" --method DELETE --path /bucket/object \
    --expected-status "${STATUS_NONE}" "${ONCE[@]}"
request "${S3_PREFIX}_root_post.poly" --method POST --path '/bucket?delete' \
    --body "${RUN}/delete.xml" --expected-status "${STATUS_OK}" "${ONCE[@]}"
request "${S3_PREFIX}_bucket_delete.poly" --method DELETE --path /bucket \
    --expected-status "${STATUS_NONE}" "${ONCE[@]}"
stop_gateway

inventory
printf 'PolyASM validation passed.\n'
