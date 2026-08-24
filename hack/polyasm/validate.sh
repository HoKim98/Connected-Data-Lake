#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -euo pipefail

[ "$#" -eq 0 ]
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd -- "${ROOT}"
export CARGO_INCREMENTAL=0

# Validation owns exactly one tree. `run` is this run's scratch and never
# survives; `native` and `guest` are Cargo caches, so a rerun is warm instead
# of cold. Every artifact a previous run left behind -- its scratch, its linked
# binaries and its uplifted modules -- is discarded before Cargo starts, so no
# stale module can satisfy `inventory` and storage never accumulates.
WORK="${ROOT}/target/polyasm-validation"
RUN="${WORK}/run"
export CARGO_TARGET_DIR="${WORK}/native"
STAGE1="${WORK}/guest"
NATIVE="${CARGO_TARGET_DIR}/production"
DEBUG="${CARGO_TARGET_DIR}/debug"
GUEST="${STAGE1}/polyasm-unknown-unknown/debug"
PROFILE="${STAGE1}/polyasm-unknown-unknown/production"
function discard() {
    local DIR
    for DIR in "$@"; do
        [ -n "${DIR}" ]
        [ "${DIR#"${WORK}/"}" != "${DIR}" ]
        [ ! -d "${DIR}" ] || find "${DIR}" -mindepth 1 -maxdepth 1 -type f \
            -exec sudo -n rm -f -- {} +
    done
}
mkdir -p -- "${ROOT}/target" "${WORK}"
find /tmp -maxdepth 1 -type d -user "$(id -u)" \
    -name 'polyasm-validation.*' -exec rm -rf -- {} +
find "${ROOT}/target" -mindepth 1 -maxdepth 1 \
    \( -name 'polyasm-validation.*' -o -name 's3-router-*' \) \
    -exec sudo -n rm -rf -- {} +
sudo -n rm -rf -- "${RUN}"
discard "${NATIVE}" "${DEBUG}" "${GUEST}" "${PROFILE}"
mkdir -m 700 "${RUN}"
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
    [ "${#BUILT[@]}" -eq 18 ]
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
    for _ in {1..120}; do
        if exec 9<>"/dev/tcp/127.0.0.1/${PORT}" 2>/dev/null; then
            exec 9>&-
            READY=1
            break
        fi
        sleep 1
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
for ENGINE in ebpf interpreter wasm; do
    measured "${HELLO}" "${POLYTIME}" run "${HELLO}" --engine "${ENGINE}"
done

SCENARIOS=(
    wasm-direct-scenario-get-http-server
    wasm-direct-scenario-hello-ws
    wasm-direct-scenario-log-filter-http-server
    wasm-direct-scenario-log-filter-pipe
)
for SCENARIO in "${SCENARIOS[@]}"; do
    CARGO_TARGET_DIR="${STAGE1}" cargo +polyasm-stage1 check --locked \
        --no-default-features --target polyasm-unknown-unknown -p "${SCENARIO}"
done
for SCENARIO in \
    wasm-direct-scenario-hello-epipe \
    wasm-direct-scenario-hello-nvme \
    wasm-direct-scenario-log-filter-local
do
    CARGO_TARGET_DIR="${STAGE1}" cargo +polyasm-stage1 check --locked \
        -p "${SCENARIO}"
done
# Guest modules are functional inputs, not measurement hosts, so they build on
# the dev profile. Only `hello-world` stays on production: its jiff dependency
# fails the PolyASM endianness check at dev opt-level, so no dev-profile guest
# exists to run.
CARGO_TARGET_DIR="${STAGE1}" cargo +polyasm-stage1 build --locked \
    --target polyasm-unknown-unknown \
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
CARGO_TARGET_DIR="${STAGE1}" cargo +polyasm-stage1 build --locked \
    --profile production --target polyasm-unknown-unknown -p hello-world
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
for WORK_KIND in bench-empty foo; do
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
printf hello >"${RUN}/epipe.input"
function run_epipe() {
    truncate -s 1048576 "${RUN}/epipe.region"
    "${PRODUCER}" produce --input "${RUN}/epipe.input" \
        --path "${RUN}/epipe.region" --size 1048576 --chunk-size 512 \
        --ring-capacity 8 --pool-min-chunks 8 --timeout-ms 10000 --fold fnv &
    PRODUCER_PID=$!
    "${CONSUMER}" --capability 23 --chunk-bytes 512 --expected-bytes 5 \
        --expected-fold-value 11831194018420276491 --fold fnv \
        --module "${EPIPE_GUEST}" --pool-min-chunks 8 \
        --region "${RUN}/epipe.region" --region-bytes 1048576 \
        --ring-capacity 8 --timeout-ms 10000
    wait "${PRODUCER_PID}"
    PRODUCER_PID=''
}
measured "${EPIPE_GUEST}" run_epipe

cargo build --locked --profile production \
    -p indis26-lakehouse-q6-runner --no-default-features --features polyasm
Q6_RUNNER="${NATIVE}/indis26-lakehouse-q6-runner"
Q6_GUEST="${GUEST}/indis26_lakehouse_q6_guest.poly"
Q6_ROOT='/opt/datasets/indis26/data/lineitem'
mapfile -t Q6_FILES < <(find "${Q6_ROOT}" -maxdepth 1 -type f -name '*.parquet' | sort)
[ "${#Q6_FILES[@]}" -eq 50 ]
Q6_PATHS="$(printf '%s\n' "${Q6_FILES[@]}")"
measured "${Q6_GUEST}" "${Q6_RUNNER}" --kind polyasm \
    --module "${Q6_GUEST}" --path "${Q6_PATHS}" --depth 8 \
    --warmup 2 --samples 5 --expected-result 123304268884637 \
    --edma-kind io-uring --io-uring-capacity 1024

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
SECRET="${WORKDIR}/data/kms/username"
mkdir -p "${MODULES}" "${WORKDIR}/data/buckets/username" \
    "${WORKDIR}/data/kms" "${WORKDIR}/data/objects"
for NAME in "${MODULE_NAMES[@]:1:2}" "${MODULE_NAMES[@]:4}"; do
    ln "${GUEST}/${NAME}.poly" "${MODULES}/"
done
printf password >"${SECRET}"
printf 'keep one\ndrop\nkeep two\n' >"${RUN}/log.input"
printf 'keep one\nkeep two\n' >"${RUN}/log.output"
printf 'object payload\n' >"${RUN}/object"
printf '<Delete><Object><Key>second</Key></Object></Delete>' >"${RUN}/delete.xml"
PORT="$((39000 + $$ % 1000))"
(cd "${WORKDIR}" && exec setsid sudo -n "${GATEWAY}" gateway \
    --addr "127.0.0.1:${PORT}" --max-local-threads 1 \
    --watcher-dir "${MODULES}" --edma-kind io-uring \
    --polyasm-max-instructions-per-invocation 100000000 \
    --polyasm-max-poll-calls-per-request 1000000 \
    --polyasm-max-heap-alloc-calls-per-request 1000000 \
    --polyasm-max-heap-dealloc-calls-per-request 1000000 \
    --polyasm-max-input-bytes-per-request 67108864 \
    --polyasm-max-output-bytes-per-request 67108864) \
    >"${RUN}/gateway.log" 2>&1 &
GATEWAY_PID=$!
wait_gateway
COMMON=(--addr "127.0.0.1:${PORT}" --s3-access-key username \
    --s3-secret-key-file "${SECRET}" --s3-datetime 20260824T000000Z \
    --timeout-ms 30000)
function request() {
    local MODULE="$1"
    shift
    measured "${MODULE}" "${CLIENT}" bench-http "${COMMON[@]}" "$@"
}
request "${GUEST}/wasm_direct_scenario_get_http_server.poly" \
    --method GET --path "/scenario/get/wasm?path=${RUN}/object" \
    --expected-body "${RUN}/object" --expected-status 200 --warmup 1 --samples 3
request "${GUEST}/wasm_direct_scenario_log_filter_http_server.poly" \
    --method POST --path '/scenario/log-filter/wasm?pattern=%5Ekeep%20' \
    --body "${RUN}/log.input" --expected-body "${RUN}/log.output" \
    --expected-status 200 --warmup 1 --samples 3

S3_PREFIX="${GUEST}/wasm_direct_service_s3"
request "${S3_PREFIX}_root_get.poly" --method GET --path / \
    --expected-status 200 --samples 1
request "${S3_PREFIX}_bucket_put.poly" --method PUT --path /bucket \
    --expected-status 200 --samples 1
request "${S3_PREFIX}_bucket_head.poly" --method HEAD --path /bucket \
    --expected-status 200 --samples 1
request "${S3_PREFIX}_bucket_get.poly" --method GET --path /bucket \
    --expected-status 200 --samples 1
request "${S3_PREFIX}_object_put.poly" --method PUT --path /bucket/object \
    --body "${RUN}/object" --expected-status 200 --warmup 1 --samples 3
request "${S3_PREFIX}_object_head.poly" --method HEAD --path /bucket/object \
    --expected-status 200 --warmup 1 --samples 3
request "${S3_PREFIX}_object_get.poly" --method GET --path /bucket/object \
    --expected-body "${RUN}/object" --expected-status 200 --warmup 1 --samples 3
request "${S3_PREFIX}_object_post.poly" --method POST --path '/bucket/second?uploads' \
    --body "${RUN}/object" --expected-status 200 --samples 1
request "${S3_PREFIX}_object_delete.poly" --method DELETE --path /bucket/object \
    --expected-status 204 --samples 1
request "${S3_PREFIX}_root_post.poly" --method POST --path '/bucket?delete' \
    --body "${RUN}/delete.xml" --expected-status 200 --samples 1
request "${S3_PREFIX}_bucket_delete.poly" --method DELETE --path /bucket \
    --expected-status 204 --samples 1
stop_gateway

inventory
printf 'PolyASM validation passed.\n'
