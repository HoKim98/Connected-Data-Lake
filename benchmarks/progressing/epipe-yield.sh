#!/usr/bin/env bash

set -euo pipefail
set -a
. "${WORKSPACE:-$HOME/workspace}/.env"
. "$PROJECTS_ROOT/connected-data-lake/.env"
set +a

export RUST_BACKTRACE='full'
export RUST_LOG='error'
export RUSTC_BOOTSTRAP='1'
export WASM_DIRECT_EDMA_KIND='blocking'

BUILD_ROOT='/mnt/build'
BENCH_ARTIFACT_ROOT="${BUILD_ROOT}/connected-data-lake/bench-artifacts-custom"
export EPIPE_FS_SRC="${BENCH_ARTIFACT_ROOT}/demo-guest-yield.src"
export EPIPE_FS_SINK="${BENCH_ARTIFACT_ROOT}/demo-guest-yield.sink"
POLYASM_TOOLCHAIN='polyasm-stage1-llvm'
POLYASM_TARGET='polyasm32-unknown-unknown'
REPO_ROOT='/home/h/Library/Connected-Data-Lake'

BENCH_PROFILE='profile'
BENCH_TARGET="$BUILD_ROOT/connected-data-lake/poly-target-custom"
export CARGO_TARGET_DIR="$BENCH_TARGET"
BENCH_FEATURES='bench,dylib-polytime,dylib-wasm-wasmtime,runtime-jit'
WD="$BENCH_TARGET/$BENCH_PROFILE/wasm-direct"
ART="$BENCH_ARTIFACT_ROOT/poly"
CRITERION_TARGET="$BUILD_ROOT/connected-data-lake/poly-criterion-custom/final"
LLVM_EMITTER_TARGET="$BUILD_ROOT/connected-data-lake/poly-llvm-emitter-custom/final"
export POLYASM_LLVM_EMITTER="$LLVM_EMITTER_TARGET/release/polyasm-llvm-emit"
PERF="$REPO_ROOT/PERF.csv"

DATA_SIZE='64'
SAMPLE_SIZE='10'
MEASUREMENT_TIME='30s'
WARMUP_TIME='1s'
BENCH_CPU='16'
BENCH_NUMA='1'

WASM="$ART/wasmtime/demo_guest_yield.wasm"
CWASM="$ART/wasmtime/demo_guest_yield.cwasm"
POLY="$ART/polytime/demo_guest_yield.poly"
SO="$ART/polytime/demo_guest_yield.so"

cleanup() {
    rm -f -- "$EPIPE_FS_SINK"
    rm -rf -- "$CRITERION_TARGET"
}
trap cleanup EXIT

estimate_file() {
    local artifact_name="$1"
    local case_name="$2"
    local matches=()

    matches=(
        "$CRITERION_TARGET/criterion/${artifact_name}__yield__${case_name}__"*/new/estimates.json
    )
    if ((${#matches[@]} != 1)); then
        return 1
    fi
    printf '%s\n' "${matches[0]}"
}

estimate_values() {
    jq -er '
        (.slope // .mean)
        | [
            .confidence_interval.lower_bound,
            .point_estimate,
            .confidence_interval.upper_bound
        ]
        | @tsv
    ' "$1"
}

shopt -s nullglob
mkdir -p -- "$BENCH_ARTIFACT_ROOT" "$ART/wasmtime" "$ART/polytime"
rm -f -- "$EPIPE_FS_SINK" "$WASM" "$CWASM" "$POLY" "$SO"
rm -rf -- "$CRITERION_TARGET"
dd if='/dev/random' of="$EPIPE_FS_SRC" bs=4K count="$DATA_SIZE" status=none

timeout 15m "$CARGO" build \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --profile "$BENCH_PROFILE" \
    --package wasm-direct \
    --no-default-features \
    --features "$BENCH_FEATURES"
test -x "$WD"

timeout 30m env CARGO_TARGET_DIR="$LLVM_EMITTER_TARGET" \
    "$CARGO" build \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --release \
    --package polytime-frontend-llvm \
    --bin polyasm-llvm-emit \
    --features std,tracing
test -x "$POLYASM_LLVM_EMITTER"

timeout 30m "$WD" build \
    --package demo-guest-yield \
    --profile "$BENCH_PROFILE" \
    --target wasm32-unknown-unknown \
    --artifact-dir "$ART/wasmtime"
test -s "$WASM"
test -s "$CWASM"

timeout 90m "$WD" build \
    --package demo-guest-yield \
    --profile "$BENCH_PROFILE" \
    --target "$POLYASM_TARGET" \
    --toolchain "$POLYASM_TOOLCHAIN" \
    --artifact-dir "$ART/polytime"
test -s "$POLY"
test -s "$SO"

BENCH_ARGS=(
    --profile "$BENCH_PROFILE"
    --sample-size "$SAMPLE_SIZE"
    --warmup-time "$WARMUP_TIME"
    --measurement-time "$MEASUREMENT_TIME"
    --confidence-level 0.95
    --namespace '^yield$'
    --name '^epipe-stage-[12]$'
)
STAGE_2_BENCH_ARGS=(
    --profile "$BENCH_PROFILE"
    --sample-size "$SAMPLE_SIZE"
    --warmup-time "$WARMUP_TIME"
    --measurement-time "$MEASUREMENT_TIME"
    --confidence-level 0.95
    --namespace '^yield$'
    --name '^epipe-stage-2$'
)

rm -f -- "$EPIPE_FS_SINK"
timeout 10m env CARGO_TARGET_DIR="$CRITERION_TARGET" \
    numactl --physcpubind="$BENCH_CPU" --membind="$BENCH_NUMA" -- \
    "$WD" bench "${BENCH_ARGS[@]}" "$CWASM"
cmp -- "$EPIPE_FS_SRC" "$EPIPE_FS_SINK"

rm -f -- "$EPIPE_FS_SINK"
timeout 10m env CARGO_TARGET_DIR="$CRITERION_TARGET" \
    numactl --physcpubind="$BENCH_CPU" --membind="$BENCH_NUMA" -- \
    "$WD" bench "${BENCH_ARGS[@]}" "$POLY"
cmp -- "$EPIPE_FS_SRC" "$EPIPE_FS_SINK"

WASM_STAGE_1_REPORT="$(estimate_file 'demo_guest_yield.cwasm' 'epipe-stage-1')"
WASM_STAGE_2_WP_REPORT="$(estimate_file 'demo_guest_yield.cwasm' 'epipe-stage-2')"
POLY_STAGE_1_REPORT="$(estimate_file 'demo_guest_yield.so' 'epipe-stage-1')"
POLY_STAGE_2_WP_REPORT="$(estimate_file 'demo_guest_yield.so' 'epipe-stage-2')"

WASM_STAGE_1_VALUES="$(estimate_values "$WASM_STAGE_1_REPORT")"
WASM_STAGE_2_WP_VALUES="$(estimate_values "$WASM_STAGE_2_WP_REPORT")"
POLY_STAGE_1_VALUES="$(estimate_values "$POLY_STAGE_1_REPORT")"
POLY_STAGE_2_WP_VALUES="$(estimate_values "$POLY_STAGE_2_WP_REPORT")"

IFS=$'\t' read -r WASM_STAGE_1_LOWER WASM_STAGE_1_ESTIMATE WASM_STAGE_1_UPPER <<< "$WASM_STAGE_1_VALUES"
IFS=$'\t' read -r WASM_STAGE_2_WP_LOWER WASM_STAGE_2_WP_ESTIMATE WASM_STAGE_2_WP_UPPER <<< "$WASM_STAGE_2_WP_VALUES"
IFS=$'\t' read -r POLY_STAGE_1_LOWER POLY_STAGE_1_ESTIMATE POLY_STAGE_1_UPPER <<< "$POLY_STAGE_1_VALUES"
IFS=$'\t' read -r POLY_STAGE_2_WP_LOWER POLY_STAGE_2_WP_ESTIMATE POLY_STAGE_2_WP_UPPER <<< "$POLY_STAGE_2_WP_VALUES"

rm -f -- "$EPIPE_FS_SINK"
timeout 10m env CARGO_TARGET_DIR="$CRITERION_TARGET" \
    numactl --physcpubind="$BENCH_CPU" --membind="$BENCH_NUMA" -- \
    "$WD" bench "${STAGE_2_BENCH_ARGS[@]}" "$POLY"
cmp -- "$EPIPE_FS_SRC" "$EPIPE_FS_SINK"

rm -f -- "$EPIPE_FS_SINK"
timeout 10m env CARGO_TARGET_DIR="$CRITERION_TARGET" \
    numactl --physcpubind="$BENCH_CPU" --membind="$BENCH_NUMA" -- \
    "$WD" bench "${STAGE_2_BENCH_ARGS[@]}" "$CWASM"
cmp -- "$EPIPE_FS_SRC" "$EPIPE_FS_SINK"

WASM_STAGE_2_PW_REPORT="$(estimate_file 'demo_guest_yield.cwasm' 'epipe-stage-2')"
POLY_STAGE_2_PW_REPORT="$(estimate_file 'demo_guest_yield.so' 'epipe-stage-2')"
WASM_STAGE_2_PW_VALUES="$(estimate_values "$WASM_STAGE_2_PW_REPORT")"
POLY_STAGE_2_PW_VALUES="$(estimate_values "$POLY_STAGE_2_PW_REPORT")"
IFS=$'\t' read -r WASM_STAGE_2_PW_LOWER WASM_STAGE_2_PW_ESTIMATE WASM_STAGE_2_PW_UPPER <<< "$WASM_STAGE_2_PW_VALUES"
IFS=$'\t' read -r POLY_STAGE_2_PW_LOWER POLY_STAGE_2_PW_ESTIMATE POLY_STAGE_2_PW_UPPER <<< "$POLY_STAGE_2_PW_VALUES"

awk -v poly="$POLY_STAGE_1_ESTIMATE" -v wasmtime="$WASM_STAGE_1_ESTIMATE" \
    'BEGIN { exit !(poly < wasmtime) }'
awk \
    -v poly="$POLY_STAGE_2_WP_ESTIMATE" \
    -v wasmtime="$WASM_STAGE_2_WP_ESTIMATE" \
    -v poly_lower="$POLY_STAGE_2_WP_LOWER" \
    -v poly_upper="$POLY_STAGE_2_WP_UPPER" \
    -v wasmtime_lower="$WASM_STAGE_2_WP_LOWER" \
    -v wasmtime_upper="$WASM_STAGE_2_WP_UPPER" \
    'BEGIN {
        faster = poly < wasmtime
        equivalent = poly_lower <= wasmtime_upper && wasmtime_lower <= poly_upper
        exit !(faster || equivalent)
    }'
awk \
    -v poly="$POLY_STAGE_2_PW_ESTIMATE" \
    -v wasmtime="$WASM_STAGE_2_PW_ESTIMATE" \
    -v poly_lower="$POLY_STAGE_2_PW_LOWER" \
    -v poly_upper="$POLY_STAGE_2_PW_UPPER" \
    -v wasmtime_lower="$WASM_STAGE_2_PW_LOWER" \
    -v wasmtime_upper="$WASM_STAGE_2_PW_UPPER" \
    'BEGIN {
        faster = poly < wasmtime
        equivalent = poly_lower <= wasmtime_upper && wasmtime_lower <= poly_upper
        exit !(faster || equivalent)
    }'

TODAY="$(date -u +%Y-%m-%d)"
WASM_MD5="$(md5sum "$WASM" | cut -d ' ' -f 1)"
CWASM_MD5="$(md5sum "$CWASM" | cut -d ' ' -f 1)"
POLY_MD5="$(md5sum "$POLY" | cut -d ' ' -f 1)"
SO_MD5="$(md5sum "$SO" | cut -d ' ' -f 1)"

exec 9>> "$PERF"
flock 9
{
    printf '%s,demo-guest-yield,wasmtime,llvm,stock,epipe-stage-1,%s,%s,%s,%s,30,%s,%s,epipe-yield-final-cwasm-cpu16-correct-faster\n' \
        "$TODAY" "$WASM_STAGE_1_LOWER" "$WASM_STAGE_1_ESTIMATE" "$WASM_STAGE_1_UPPER" \
        "$SAMPLE_SIZE" "$WASM_MD5" "$CWASM_MD5"
    printf '%s,demo-guest-yield,polytime-aot-dylib,llvm,%s,epipe-stage-1,%s,%s,%s,%s,30,%s,%s,epipe-yield-final-cpu16-correct-faster\n' \
        "$TODAY" "$POLYASM_TOOLCHAIN" "$POLY_STAGE_1_LOWER" "$POLY_STAGE_1_ESTIMATE" "$POLY_STAGE_1_UPPER" \
        "$SAMPLE_SIZE" "$POLY_MD5" "$SO_MD5"
    printf '%s,demo-guest-yield,wasmtime,llvm,stock,epipe-stage-2,%s,%s,%s,%s,30,%s,%s,epipe-yield-final-cwasm-cpu16-correct-faster-or-ci-equivalent-order-wp\n' \
        "$TODAY" "$WASM_STAGE_2_WP_LOWER" "$WASM_STAGE_2_WP_ESTIMATE" "$WASM_STAGE_2_WP_UPPER" \
        "$SAMPLE_SIZE" "$WASM_MD5" "$CWASM_MD5"
    printf '%s,demo-guest-yield,polytime-aot-dylib,llvm,%s,epipe-stage-2,%s,%s,%s,%s,30,%s,%s,epipe-yield-final-cpu16-correct-faster-or-ci-equivalent-order-wp\n' \
        "$TODAY" "$POLYASM_TOOLCHAIN" "$POLY_STAGE_2_WP_LOWER" "$POLY_STAGE_2_WP_ESTIMATE" "$POLY_STAGE_2_WP_UPPER" \
        "$SAMPLE_SIZE" "$POLY_MD5" "$SO_MD5"
    printf '%s,demo-guest-yield,polytime-aot-dylib,llvm,%s,epipe-stage-2,%s,%s,%s,%s,30,%s,%s,epipe-yield-final-cpu16-correct-faster-or-ci-equivalent-order-pw\n' \
        "$TODAY" "$POLYASM_TOOLCHAIN" "$POLY_STAGE_2_PW_LOWER" "$POLY_STAGE_2_PW_ESTIMATE" "$POLY_STAGE_2_PW_UPPER" \
        "$SAMPLE_SIZE" "$POLY_MD5" "$SO_MD5"
    printf '%s,demo-guest-yield,wasmtime,llvm,stock,epipe-stage-2,%s,%s,%s,%s,30,%s,%s,epipe-yield-final-cwasm-cpu16-correct-faster-or-ci-equivalent-order-pw\n' \
        "$TODAY" "$WASM_STAGE_2_PW_LOWER" "$WASM_STAGE_2_PW_ESTIMATE" "$WASM_STAGE_2_PW_UPPER" \
        "$SAMPLE_SIZE" "$WASM_MD5" "$CWASM_MD5"
} >&9
