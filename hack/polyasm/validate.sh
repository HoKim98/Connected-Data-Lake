#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -euo pipefail

[ "$#" -eq 0 ]
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd -- "${ROOT}"
# `.env` is local operator configuration, not caller input, and `.gitignore:27`
# keeps it out of the repository: every name below holds its literal as the
# default, so the gate runs with no arguments, no environment and no `.env`.
if [ -f "${ROOT}/.env" ]; then . "${ROOT}/.env"; fi
export CARGO_INCREMENTAL="${POLYASM_VALIDATE_CARGO_INCREMENTAL:-0}"
TARGET="${POLYASM_VALIDATE_TARGET:-polyasm-unknown-unknown}"
TOOLCHAIN="${POLYASM_VALIDATE_TOOLCHAIN:-polyasm-stage1}"
SCRATCH="${POLYASM_VALIDATE_SCRATCH:-/tmp}"; STALE_GLOB="${POLYASM_VALIDATE_STALE_GLOB:-polyasm-validation.*}"
ROUTER_GLOB="${POLYASM_VALIDATE_ROUTER_GLOB:-s3-router-*}"
RUN_MODE="${POLYASM_VALIDATE_RUN_MODE:-700}"
# A sweep glob with no literal prefix would match every sibling it is run on.
for GLOB in "${STALE_GLOB}" "${ROUTER_GLOB}"; do case "${GLOB}" in [!A-Za-z0-9]*) exit 70 ;; esac; done
MODULE_COUNT="${POLYASM_VALIDATE_MODULE_COUNT:-19}"
ENGINES="${POLYASM_VALIDATE_ENGINES:-ebpf interpreter wasm}"
HOST="${POLYASM_VALIDATE_HOST:-127.0.0.1}"; WORK_KINDS="${POLYASM_VALIDATE_WORK_KINDS:-bench-empty foo}"
EDMA_KIND="${POLYASM_VALIDATE_EDMA_KIND:-io-uring}"; STEP_TIMEOUT="${POLYASM_VALIDATE_STEP_TIMEOUT:-300s}"
EXPERIMENT_TIMEOUT="${POLYASM_VALIDATE_EXPERIMENT_TIMEOUT:-24h}"
STATUS_OK="${POLYASM_VALIDATE_STATUS_OK:-200}"; STATUS_NONE="${POLYASM_VALIDATE_STATUS_NO_CONTENT:-204}"
BENCH=(--warmup "${POLYASM_VALIDATE_HTTP_WARMUP:-1}" --samples "${POLYASM_VALIDATE_HTTP_SAMPLES:-3}")
ONCE=(--samples "${POLYASM_VALIDATE_ONE_SAMPLE:-1}")
LOG_PATTERN="${POLYASM_VALIDATE_LOG_PATTERN:-%5Ekeep%20}"

# Validation owns exactly one tree. `run` is this run's scratch and never
# survives; `native` and `guest` are Cargo caches, so a rerun is warm. Every
# artifact a previous run left -- its scratch, its linked binaries, its uplifted
# modules -- is discarded before Cargo starts, so no stale module can satisfy
# `inventory`, storage never accumulates, and one lock serialises racing sweeps.
BUILD_ROOT="${POLYASM_VALIDATE_BUILD_ROOT:-${ROOT}/target}"
WORK="${POLYASM_VALIDATE_WORK:-${BUILD_ROOT}/polyasm-validation}"
# Everything below deletes under `${WORK}`, so widening it widens an `rm -rf`.
# Only a normalised absolute path two components deep is accepted: empty,
# relative, `/`, `//`, a trailing slash or any `..` exits 70 before any delete.
case "${WORK}" in */ | *//* | *'/../'* | */.. | *[][*?]*) exit 70 ;; esac
case "${WORK}" in /*/*) ;; *) exit 70 ;; esac
RUN="${WORK}/run"; export CARGO_TARGET_DIR="${WORK}/native"
STAGE1="${WORK}/guest"
NATIVE="${CARGO_TARGET_DIR}/production"
DEBUG="${CARGO_TARGET_DIR}/debug"
DEV="${STAGE1}/${TARGET}/debug"; GUEST="${STAGE1}/${TARGET}/production"
function discard() {
    local DIR; for DIR in "$@"; do
        [ -n "${DIR}" ]
        [ "${DIR#"${WORK}/"}" != "${DIR}" ]
        case "${DIR}" in *'/../'* | */..) exit 70 ;; esac
        [ ! -d "${DIR}" ] || find "${DIR}" -mindepth 1 -maxdepth 1 -type f \
            -exec sudo -n rm -f -- {} +
    done
}
mkdir -p -- "${WORK}"; exec 8>"${WORK}/lock"; flock 8
find "${SCRATCH}" -maxdepth 1 -type d -user "$(id -u)" \
    -name "${STALE_GLOB}" -exec rm -rf -- {} +
# A relocated build root strands the previous tree under its old parent, so
# the work basename is swept everywhere except at its configured path.
WORK_NAME="$(basename -- "${WORK}")"
for STALE in "${BUILD_ROOT}" "${ROOT}/target" "$(dirname -- "${WORK}")"; do
    [ ! -d "${STALE}" ] || find "${STALE}" -mindepth 1 -maxdepth 1 \
        \( -name "${STALE_GLOB}" -o -name "${ROUTER_GLOB}" -o -name "${WORK_NAME}" \) \
        ! -path "${WORK}" -exec sudo -n rm -rf -- {} +
done
sudo -n rm -rf -- "${RUN}"
discard "${NATIVE}" "${DEBUG}" "${DEV}" "${GUEST}"
mkdir -m "${RUN_MODE}" "${RUN}"
GATEWAY_PID=''; PRODUCER_PID=''
function cleanup() {
    if [ -n "${PRODUCER_PID}" ]; then
        kill -TERM "${PRODUCER_PID}" 2>/dev/null || true
        wait "${PRODUCER_PID}" 2>/dev/null || true
    fi
    if [ -n "${GATEWAY_PID}" ]; then
        sudo -n kill -TERM -- "-${GATEWAY_PID}" 2>/dev/null || true
        wait "${GATEWAY_PID}" 2>/dev/null || true
    fi
    [ "${RUN}" = "${WORK}/run" ] || exit 70; sudo -n rm -rf -- "${RUN}"
}
trap cleanup EXIT HUP INT TERM

declare -A BUILT EXECUTED TIMED
function module_key() { stat -c '%d:%i' -- "$1"; }
function built() { [ -f "$1" ] && [ -s "$1" ] && [ ! -L "$1" ]; BUILT["$(module_key "$1")"]=1; }
function executed() { local KEY; KEY="$(module_key "$1")"; [ -n "${BUILT[$KEY]:-}" ]; EXECUTED["${KEY}"]=1; }
function timed() { local KEY; KEY="$(module_key "$1")"; [ -n "${EXECUTED[$KEY]:-}" ]; TIMED["${KEY}"]=1; }
# A step polled forever never returns, so each runs under a bound, and a shell
# function is bounded per command, not whole, which would orphan the PIDs
# `cleanup` reaps. `STEP_BOUND` names it at the call site: which bound a step
# needs is what the step means. `STEP_TIMEOUT` budgets build, test and setup,
# where an overrun is an implementation defect; `EXPERIMENT_TIMEOUT` only reaps
# a wedged step that is a valid experiment, whose time the budget excludes.
function bounded() {
    [ "$(type -t "$1")" != 'function' ] || { "$@"; return; }
    timeout -k "${STEP_BOUND:-${STEP_TIMEOUT}}" "${STEP_BOUND:-${STEP_TIMEOUT}}" "$@"
}
# `MEASURED_NS` outlives the call, so a caller can compare two runs of one module.
function measured() {
    local MODULE="$1" START STOP; shift
    START="$(date +%s%N)"
    bounded "$@"
    STOP="$(date +%s%N)"
    [ "${STOP}" -gt "${START}" ]
    MEASURED_NS=$((STOP - START)); printf 'measured\t%s\t%s\n' "${MODULE##*/}" "${MEASURED_NS}"
    executed "${MODULE}"; timed "${MODULE}"
}
function inventory() {
    local KEY MODULE; [ "${#BUILT[@]}" -eq "${MODULE_COUNT}" ]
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
        find "${DEV}" "${GUEST}" -maxdepth 1 -type f -name '*.poly' -print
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
            exec 9>&-; READY=1; break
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
cargo test --locked -p polyasm-runtime --features jit,linux-kernel,portable,std
cargo test --locked -p wasm-direct-http --features std,serde-full,macros,tracing,runtime
cargo test --locked -p polyasm-format --features compiler-private
cargo test --locked -p polyasm-frontend
# Both `polyasm-host` test roots require `epipe-runtime`, the only feature
# supplying the `EpipeRunHostRaw` their guest imports; without it Cargo skips
# them silently. Both also demand the campaign's `POLYASM_EPIPE_*` environment,
# which only `epipe_exact_campaign.py` supplies, and only to
# `epipe_exact_adapter`: `epipe_guest_replacement` has no executor anywhere.
cargo test --locked -p polyasm-host --features runtime --lib
cargo build --locked -p polyasm-host --features epipe-runtime --tests

cargo build --locked --profile production -p polyasm-cli --bin polytime --features hosted,jit,pinned-memory
POLYTIME="${NATIVE}/polytime"
HELLO="${RUN}/hello.poly"
"${POLYTIME}" hello -o "${HELLO}"
built "${HELLO}"
for ENGINE in ${ENGINES}; do
    measured "${HELLO}" "${POLYTIME}" run "${HELLO}" --engine "${ENGINE}"
done

# W3 is one measurement, not a trade. One C unit becomes one module, emits
# every Tier-1 artifact, architecture and board, and then the same bytes run
# twice: pinned to the portable lane, and placed automatically. Portability
# fails when an emission is lost or the pinned portable run stops answering;
# performance fails when the placed route is not the planner's proven minimum,
# is not strictly cheaper than the portable lane it kept, or falls back.
W3_TARGETS="${POLYASM_VALIDATE_W3_TARGETS:-ebpf xdp wasm rust native:x86_64 \
native:aarch64 native:riscv64 verilog:xilinx-zynq-7000-100mhz \
verilog:xilinx-alveo-u250-250mhz verilog:intel-agilex-300mhz}"
W3_LANE='^candidate: .*available=true .*lane=\([A-Za-z]*\) .*-total-ns=\([0-9]*\) .*'
W3="${RUN}/w3.poly"; PLACE="${RUN}/w3.placement"; PINNED="${RUN}/w3.pinned"
# One name both pins the run and names the fallback placement has to keep, so
# the lane proved available is exactly the lane proved to answer.
W3_RESULT="${POLYASM_VALIDATE_W3_RESULT:-2}"; PORTABLE="${POLYASM_VALIDATE_W3_PORTABLE:-Wasm}"
# Bash ends `${NAME:-...}` at the first bare `}`, so the default spells C's
# braces as the `%b` octal escapes an overriding literal never needs.
printf '%b' "${POLYASM_VALIDATE_W3_SOURCE:-uint32_t w3(void) \173 return 2; \175}" >"${RUN}/w3.c"
"${POLYTIME}" compile-c "${RUN}/w3.c" -o "${W3}"
built "${W3}"
for EMIT in ${W3_TARGETS}; do
    "${POLYTIME}" emit "${W3}" --target "${EMIT}" -o "${RUN}/emit.${EMIT//:/-}"
done
[ "$(find "${RUN}" -name 'emit.*' -size +0c | wc -l)" -eq "${POLYASM_VALIDATE_W3_ARTIFACTS:-10}" ]
function pin() { bounded "${POLYTIME}" run "$1" --engine "${PORTABLE,,}" >"${PINNED}"; }
function place() { bounded "${POLYTIME}" run "$1" --show-placement >"${PLACE}"; }
measured "${W3}" pin "${W3}"; [ "$(cat -- "${PINNED}")" = "${W3_RESULT}" ]
PINNED_NS="${MEASURED_NS}"
measured "${W3}" place "${W3}"
mapfile -t LANES < <(sed -n "s/${W3_LANE}/\2 \1/p" "${PLACE}" | sort -n)
[ "${#LANES[@]}" -eq "${POLYASM_VALIDATE_W3_LANES:-4}" ]
[ "${LANES[0]%% *}" -lt "$(printf '%s\n' "${LANES[@]}" | sed -n "s/ ${PORTABLE}\$//p")" ]
grep -q -- '^placement: .*proof=ExhaustiveFixedCharge optimal=true ' "${PLACE}"
grep -q -- "^routed: .*outcome=offload .*lane=${LANES[0]#* } " "${PLACE}"
grep -q -- " fallback_regions=${POLYASM_VALIDATE_W3_FALLBACKS:-0} " "${PLACE}"
[ "$(tail -1 -- "${PLACE}")" = "${W3_RESULT}" ]
printf 'portable\t%s\t%s\t%s\t%s\t%s\n' "${W3##*/}" "${PINNED_NS}" "${MEASURED_NS}" "${#LANES[@]}" "${LANES[*]}"

SCENARIOS=(wasm-direct-scenario-get-http-server wasm-direct-scenario-hello-ws
    wasm-direct-scenario-log-filter-http-server
    wasm-direct-scenario-log-filter-pipe)
for SCENARIO in "${SCENARIOS[@]}"; do
    CARGO_TARGET_DIR="${STAGE1}" cargo "+${TOOLCHAIN}" check --locked \
        --no-default-features --target "${TARGET}" -p "${SCENARIO}"
done
LOCAL=(wasm-direct-scenario-hello-epipe wasm-direct-scenario-hello-nvme
    wasm-direct-scenario-log-filter-local)
for SCENARIO in "${LOCAL[@]}"; do
    CARGO_TARGET_DIR="${STAGE1}" cargo "+${TOOLCHAIN}" check --locked \
        -p "${SCENARIO}"
done
# Every binary a measurement runs -- guest as much as host -- is built on the
# production profile, so what the gate times is what ships; `hello-world` has
# no other build either, its jiff dependency failing the PolyASM endianness
# check at dev opt-level. Each guest still builds alone: one shared invocation
# unifies features graph-wide and re-enables `export` on a service whose
# sibling declared `default-features = false`, colliding on `guest::rpc::http`.
MODULE_NAMES=(polyasm_cargo_example wasm_direct_scenario_get_http_server
    wasm_direct_scenario_log_filter_http_server demo_epipe_guest
    indis26_lakehouse_q6_guest
    wasm_direct_service_s3_root_get wasm_direct_service_s3_root_post
    wasm_direct_service_s3_bucket_delete wasm_direct_service_s3_bucket_get
    wasm_direct_service_s3_bucket_head wasm_direct_service_s3_bucket_put
    wasm_direct_service_s3_object_delete wasm_direct_service_s3_object_get
    wasm_direct_service_s3_object_head wasm_direct_service_s3_object_post
    wasm_direct_service_s3_object_put hello_world)
for NAME in "${MODULE_NAMES[@]}"; do
    CARGO_TARGET_DIR="${STAGE1}" cargo "+${TOOLCHAIN}" build --locked \
        --profile production --target "${TARGET}" -p "${NAME//_/-}"
done
for NAME in "${MODULE_NAMES[@]}"; do built "${GUEST}/${NAME}.poly"; done
HELLO_GUEST="${GUEST}/hello_world.poly"

EXAMPLE="${GUEST}/polyasm_cargo_example.poly"
measured "${EXAMPLE}" "${POLYTIME}" run "${EXAMPLE}" --interpreter

cargo build --locked --profile production -p hello-world-runner --no-default-features --features polyasm
HELLO_RUNNER="${NATIVE}/hello-world-runner"
for WORK_KIND in ${WORK_KINDS}; do
    measured "${HELLO_GUEST}" "${HELLO_RUNNER}" \
        --module "${HELLO_GUEST}" --work "${WORK_KIND}"
done

cargo build --locked --profile production -p demo-cxl-guest-runner --bin cxl-guest-runner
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
    bounded "${CONSUMER}" --capability "${EPIPE_CAPABILITY}" \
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
Q6_RUNNER="${NATIVE}/indis26-lakehouse-q6-runner"; Q6_GUEST="${GUEST}/indis26_lakehouse_q6_guest.poly"
Q6_ROOT="${POLYASM_VALIDATE_Q6_ROOT:-/opt/datasets/indis26/data/lineitem}"
# A transient mount fault enumerates a short list -- a false negative, not a
# gate failure -- so the listing is retried; the count is still asserted exactly.
Q6_COUNT="${POLYASM_VALIDATE_Q6_FILE_COUNT:-50}"
for _ in $(seq 1 "${POLYASM_VALIDATE_Q6_LIST_TRIES:-5}"); do
    mapfile -t Q6_FILES < <(find "${Q6_ROOT}" -maxdepth 1 -type f \
        -name "${POLYASM_VALIDATE_Q6_GLOB:-*.parquet}" | sort)
    [ "${#Q6_FILES[@]}" -ne "${Q6_COUNT}" ] || break
    sleep "${POLYASM_VALIDATE_Q6_LIST_SLEEP:-2}"
done
[ "${#Q6_FILES[@]}" -eq "${Q6_COUNT}" ]
Q6_PATHS="$(printf '%s\n' "${Q6_FILES[@]}")"
STEP_BOUND="${EXPERIMENT_TIMEOUT}" measured "${Q6_GUEST}" "${Q6_RUNNER}" --kind polyasm \
    --module "${Q6_GUEST}" --path "${Q6_PATHS}" \
    --depth "${POLYASM_VALIDATE_Q6_DEPTH:-8}" \
    --warmup "${POLYASM_VALIDATE_Q6_WARMUP:-2}" \
    --samples "${POLYASM_VALIDATE_Q6_SAMPLES:-5}" \
    --expected-result "${POLYASM_VALIDATE_Q6_EXPECTED:-123304268884637}" \
    --edma-kind "${EDMA_KIND}" \
    --io-uring-capacity "${POLYASM_VALIDATE_Q6_URING_CAPACITY:-1024}"

GATEWAY="${RUN}/gateway"; CLIENT="${RUN}/client"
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
for NAME in "${MODULE_NAMES[@]:1:2}" "${MODULE_NAMES[@]:4:12}"; do
    ln "${GUEST}/${NAME}.poly" "${MODULES}/"
done
printf '%b' "${POLYASM_VALIDATE_S3_SECRET_KEY:-password}" >"${SECRET}"
printf '%b' "${POLYASM_VALIDATE_LOG_INPUT:-keep one\ndrop\nkeep two\n}" >"${RUN}/log.input"
printf '%b' "${POLYASM_VALIDATE_LOG_OUTPUT:-keep one\nkeep two\n}" >"${RUN}/log.output"
printf '%b' "${POLYASM_VALIDATE_OBJECT_BODY:-object payload\n}" >"${RUN}/object"
printf '%b' "${POLYASM_VALIDATE_DELETE_XML:-<Delete><Object><Key>second</Key></Object></Delete>}" \
    >"${RUN}/delete.xml"
PORT="$(( ${POLYASM_VALIDATE_PORT_BASE:-39000} + $$ % ${POLYASM_VALIDATE_PORT_SPAN:-1000} ))"
(cd "${WORKDIR}" && exec setsid sudo -n "${GATEWAY}" gateway --addr "${HOST}:${PORT}" \
    --max-local-threads "${POLYASM_VALIDATE_MAX_LOCAL_THREADS:-1}" \
    --watcher-dir "${MODULES}" --edma-kind "${EDMA_KIND}" \
    --polyasm-max-instructions-per-invocation "${POLYASM_VALIDATE_MAX_INSTRUCTIONS:-100000000}" \
    --polyasm-max-call-depth-per-invocation "${POLYASM_VALIDATE_MAX_CALL_DEPTH:-512}" \
    --polyasm-max-poll-calls-per-request "${POLYASM_VALIDATE_MAX_POLL_CALLS:-1000000}" \
    --polyasm-max-heap-alloc-calls-per-request "${POLYASM_VALIDATE_MAX_HEAP_ALLOC:-1000000}" \
    --polyasm-max-heap-dealloc-calls-per-request "${POLYASM_VALIDATE_MAX_HEAP_DEALLOC:-1000000}" \
    --polyasm-max-input-bytes-per-request "${POLYASM_VALIDATE_MAX_INPUT_BYTES:-67108864}" \
    --polyasm-max-output-bytes-per-request "${POLYASM_VALIDATE_MAX_OUTPUT_BYTES:-67108864}" \
    --polyasm-object-root "${POLYASM_VALIDATE_OBJECT_ROOT:-./data/objects}") \
    >"${RUN}/gateway.log" 2>&1 &
GATEWAY_PID=$!
wait_gateway
COMMON=(--addr "${HOST}:${PORT}" --s3-access-key "${S3_KEY}" \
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
