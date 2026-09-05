#!/bin/bash

set -eu -o pipefail
set -a
. "${WORKSPACE:-$HOME/workspace}/.env"
. "$PROJECTS_ROOT/connected-data-lake/.env"
set +a

printf 'loadavg_start\t%s\n' "$(cat /proc/loadavg)"
trap "printf 'loadavg_end\t%s\n' \"\$(cat /proc/loadavg)\"" EXIT

export RUST_BACKTRACE='full'
export RUST_LOG='error'
# export RUSTFLAGS="--cfg=tokio_unstable --check-cfg=cfg(target_abi,values(\"polyasm\")) --check-cfg=cfg(target_pointer_width,values(\"128\")) -Zexport-executable-symbols -Zhigher-ranked-assumptions"
export RUSTC_BOOTSTRAP='1'
export WASM_DIRECT_EDMA_KIND='blocking'

BUILD_ROOT='/mnt/build'
BENCH_ARTIFACT_ROOT="${BUILD_ROOT}/connected-data-lake/bench-artifacts-custom-2"
export EPIPE_FS_SRC="${BENCH_ARTIFACT_ROOT}/demo-guest-yield.src"
export EPIPE_FS_SINK="${BENCH_ARTIFACT_ROOT}/demo-guest-yield.sink"
POLYASM_TOOLCHAIN='polyasm-stage1-llvm'  # polyasm-stage1-llvm
REPO_ROOT='/home/h/Library/Connected-Data-Lake'

BENCH_PROFILE='profile'
BENCH_TARGET="$BUILD_ROOT/connected-data-lake/poly-target-custom-2"
export CARGO_TARGET_DIR="$BENCH_TARGET"
BENCH_FEATURES='bench,dylib-polytime,dylib-wasm-wasmtime,runtime-jit'
WD="$BENCH_TARGET/$BENCH_PROFILE/wasm-direct"
ART="$BENCH_ARTIFACT_ROOT/poly"
CRIT="$BUILD_ROOT/connected-data-lake/poly-criterion-custom-2"

DATA_SIZE='64'
DELAY='15000'
SAMPLE_SIZE='10'

MEASUREMENT_TIME='1s'
WARMUP_TIME='1s'
IO_TIMEOUT='1m'
HOST_BUILD_TIMEOUT='15m'
GUEST_BUILD_TIMEOUT='30m'
BENCH_TIMEOUT='10m'
FLAMEGRAPH_TIMEOUT='5m'

printf 'src_bytes\t'
timeout --signal=TERM --kill-after=30s "$IO_TIMEOUT" dd if="/dev/random" of=$EPIPE_FS_SRC bs=4K count="${DATA_SIZE}" 2>&1 | tail -1
rm -f "$EPIPE_FS_SINK"

# rm -rf \
#     /mnt/build/connected-data-lake/poly-target-custom-2/profile \
#     /mnt/build/connected-data-lake/poly-target-custom-2/polyasm-unknown-unknown
rm -rf /mnt/build/connected-data-lake/poly-target-custom-2/polyasm-unknown-unknown

timeout --signal=TERM --kill-after=30s "$HOST_BUILD_TIMEOUT" "$CARGO" build --manifest-path "$REPO_ROOT/Cargo.toml" --profile "$BENCH_PROFILE" --package wasm-direct --no-default-features --features "$BENCH_FEATURES" && host_build_exit=0 || host_build_exit=$?
printf 'host_build_exit\t%s\n' "$host_build_exit"
test "$host_build_exit" -eq 0 || exit "$host_build_exit"

# "$WD" run --package demo-guest-yield --profile "$BENCH_PROFILE" --target wasm32-unknown-unknown --artifact-dir "$ART/wasmtime"
# printf 'guest_build_wasmtime_exit\t%s\n' "$?"

# "$WD" run --package demo-guest-yield --profile "$BENCH_PROFILE" --features unwind --artifact-dir "$ART/native"
# printf 'guest_build_native_exit\t%s\n' "$?"

timeout --signal=TERM --kill-after=30s "$GUEST_BUILD_TIMEOUT" "$WD" run --package demo-guest-yield --profile "$BENCH_PROFILE" --target polyasm-unknown-unknown --toolchain "$POLYASM_TOOLCHAIN" --artifact-dir "$ART/polytime" && guest_build_polytime_exit=0 || guest_build_polytime_exit=$?
printf 'guest_build_polytime_exit\t%s\n' "$guest_build_polytime_exit"
test "$guest_build_polytime_exit" -eq 0 || exit "$guest_build_polytime_exit"

# env CARGO_TARGET_DIR="$CRIT/r1" numactl --physcpubind=14 --membind=1 -- perf record -F 99 -g --delay="${DELAY}" -- "$WD" bench --profile "$BENCH_PROFILE" --sample-size "${SAMPLE_SIZE}" --warmup-time "${WARMUP_TIME}" --measurement-time "${MEASUREMENT_TIME}" --confidence-level 0.95 \
#     "$ART/wasmtime/demo_guest_yield.wasm" ${@:1} \
#     && sleep 5 && mv perf.data perf-wasmtime.data && flamegraph --perfdata perf-wasmtime.data -o flamegraph-wasmtime.svg
# printf 'bench_wasmtime_exit\t%s\n' "$?"
# printf 'sink_after_wasmtime\t'
# dd if="$EPIPE_FS_SINK" of=/dev/null 2>&1 | tail -1
# rm -f "$EPIPE_FS_SINK"

# env CARGO_TARGET_DIR="$CRIT/r1" numactl --physcpubind=14 --membind=1 -- perf record -F 99 -g --delay="${DELAY}" -- "$WD" bench --profile "$BENCH_PROFILE" --sample-size "${SAMPLE_SIZE}" --warmup-time "${WARMUP_TIME}" --measurement-time "${MEASUREMENT_TIME}" --confidence-level 0.95 \
#     "$ART/native/libdemo_guest_yield.so" ${@:1} \
#     && mv perf.data perf-native.data && flamegraph --perfdata perf-native.data -o flamegraph-native.svg
# printf 'bench_native_exit\t%s\n' "$?"
# printf 'sink_after_native\t'
# dd if="$EPIPE_FS_SINK" of=/dev/null 2>&1 | tail -1
# rm -f "$EPIPE_FS_SINK"

timeout --signal=TERM --kill-after=30s "$BENCH_TIMEOUT" env CARGO_TARGET_DIR="$CRIT/r1" numactl --physcpubind=14 --membind=1 -- perf record -F 99 -g --delay="${DELAY}" -- "$WD" bench --profile "$BENCH_PROFILE" --sample-size "${SAMPLE_SIZE}" --warmup-time "${WARMUP_TIME}" --measurement-time "${MEASUREMENT_TIME}" --confidence-level 0.95 \
    "$ART/polytime/demo_guest_yield.poly" ${@:1} \
    && sleep 5 && mv perf.data perf-polytime.data && timeout --signal=TERM --kill-after=30s "$FLAMEGRAPH_TIMEOUT" flamegraph --perfdata perf-polytime.data -o flamegraph-polytime.svg
printf 'bench_polytime_exit\t%s\n' "$?"
printf 'sink_after_polytime\t'
timeout --signal=TERM --kill-after=30s "$IO_TIMEOUT" dd if="$EPIPE_FS_SINK" of=/dev/null 2>&1 | tail -1
rm -f "$EPIPE_FS_SINK"

# printf '\n=== overhead frames above wasm-direct (polytime) ===\n'
# grep -oE '<title>[^<]*</title>' flamegraph-polytime.svg | sed 's|</\?title>||g' | grep -viE 'rayon|criterion|kde|gaussian|ieee754|__exp|exp@@|evaluate<f64>|^all$|^0x|\[unknown\]|pread64|pwrite64|__mmap64|^build |libm|^bash$' | grep -iE 'polytime|polyasm|cranelift|regalloc2|hybrid|placement|verify|realloc|malloc|finish_grow'
