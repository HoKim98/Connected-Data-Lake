#!/bin/sh

# Proves both machine-wasm boundaries: the instruction machine can publish a
# standalone Wasmtime module, and `wasm-direct build` can translate a real
# compiler-produced PolyASM work table into native, Wasm, and precompiled Wasm
# artifacts without losing names, lifecycle behavior, linked data, or errors.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)
VALIDATION_ROOT=${POLYTIME_VALIDATION_TARGET_DIR:-$REPO_ROOT/target/polytime-validation}
TARGET_DIR="$VALIDATION_ROOT/wasm-direct"
ARTIFACT_DIR="$VALIDATION_ROOT/artifacts"
STANDALONE_ARTIFACT="$ARTIFACT_DIR/polytime-machine-wasm.wasm"
WASM_DIRECT="$TARGET_DIR/debug/wasm-direct"
CRANELIFT_TOOLCHAIN=${POLYASM_CRANELIFT_TOOLCHAIN:-${POLYASM_TOOLCHAIN:-polyasm-stage1}}
LLVM_TOOLCHAIN=${POLYASM_LLVM_TOOLCHAIN:-polyasm-stage1-llvm}
POLYASM_TARGET=polyasm32-unknown-unknown
ENCODED_RUSTFLAGS_SEPARATOR=$(printf '\037')

fail() {
    printf 'machine-wasm build validation refused: %s\n' "$*" >&2
    exit 1
}

require_artifact() {
    test -s "$1" || fail "missing or empty artifact $1"
}

hex_prefix() {
    od -An -v -tx1 -N8 -- "$1" | tr -d ' \n'
}

require_magic() {
    MAGIC_KIND=$1
    MAGIC_ARTIFACT=$2
    MAGIC=$(hex_prefix "$MAGIC_ARTIFACT")
    case "$MAGIC_KIND:$MAGIC" in
        elf:7f454c4602010100) ;;
        cwasm:7f454c46020101c8) ;;
        wasm:0061736d01000000) ;;
        *) fail "$MAGIC_ARTIFACT has invalid $MAGIC_KIND magic: $MAGIC" ;;
    esac
}

expect_refused() {
    REFUSAL_LOG=$1
    shift
    if "$@" >"$REFUSAL_LOG" 2>&1; then
        fail "command unexpectedly succeeded: $*"
    fi
    test -s "$REFUSAL_LOG" || fail "refusal produced no diagnostic: $*"
}

lane_cargo() {
    LANE_NAME=$1
    shift
    case "$LANE_NAME" in
        cranelift)
            LANE_TOOLCHAIN=$CRANELIFT_TOOLCHAIN
            LANE_BACKEND_FLAG=-Zcodegen-backend=cranelift
            ;;
        llvm)
            LANE_TOOLCHAIN=$LLVM_TOOLCHAIN
            LANE_BACKEND_FLAG=-Zcodegen-backend=llvm
            ;;
        *) fail "unknown rustc lane: $LANE_NAME" ;;
    esac

    LANE_TARGET_FLAGS="${CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS-} $LANE_BACKEND_FLAG"
    if [ "${CARGO_ENCODED_RUSTFLAGS+x}" = x ]; then
        if [ -n "$CARGO_ENCODED_RUSTFLAGS" ]; then
            LANE_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS$ENCODED_RUSTFLAGS_SEPARATOR$LANE_BACKEND_FLAG"
        else
            LANE_ENCODED_RUSTFLAGS=$LANE_BACKEND_FLAG
        fi
        env \
            CARGO_TARGET_DIR="$LANE_GUEST_TARGET_DIR" \
            CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_TARGET_FLAGS" \
            CARGO_ENCODED_RUSTFLAGS="$LANE_ENCODED_RUSTFLAGS" \
            POLYASM_LLVM_EMITTER="$LLVM_EMITTER" \
            cargo "+$LANE_TOOLCHAIN" "$@"
    elif [ "${RUSTFLAGS+x}" = x ]; then
        env \
            CARGO_TARGET_DIR="$LANE_GUEST_TARGET_DIR" \
            CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_TARGET_FLAGS" \
            RUSTFLAGS="${RUSTFLAGS}${RUSTFLAGS:+ }$LANE_BACKEND_FLAG" \
            POLYASM_LLVM_EMITTER="$LLVM_EMITTER" \
            cargo "+$LANE_TOOLCHAIN" "$@"
    else
        env \
            CARGO_TARGET_DIR="$LANE_GUEST_TARGET_DIR" \
            CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_TARGET_FLAGS" \
            POLYASM_LLVM_EMITTER="$LLVM_EMITTER" \
            cargo "+$LANE_TOOLCHAIN" "$@"
    fi
}

build_guest() {
    LANE_NAME=$1
    PROFILE=$2
    LANE_GUEST_TARGET_DIR="$RUN_ROOT/guest-$LANE_NAME"
    case "$PROFILE" in
        debug)
            lane_cargo "$LANE_NAME" build --locked \
                --package polyasm-demo-guest \
                --no-default-features \
                --features wasm-direct \
                --target "$POLYASM_TARGET" \
                --lib
            ;;
        release)
            lane_cargo "$LANE_NAME" build --locked \
                --package polyasm-demo-guest \
                --no-default-features \
                --features wasm-direct \
                --target "$POLYASM_TARGET" \
                --release \
                --lib
            ;;
        *) fail "unknown guest profile: $PROFILE" ;;
    esac
    GUEST_ARTIFACT="$LANE_GUEST_TARGET_DIR/$POLYASM_TARGET/$PROFILE/polyasm_demo_guest.poly"
    require_artifact "$GUEST_ARTIFACT"
}

validate_built_artifacts() {
    BUILT_DIR=$1
    BUILT_STEM=$2
    BUILT_FILE_COUNT=$3
    BUILT_OBJECT="$BUILT_DIR/$BUILT_STEM.o"
    BUILT_SO="$BUILT_DIR/$BUILT_STEM.so"
    BUILT_WASM="$BUILT_DIR/$BUILT_STEM.wasm"
    BUILT_CWASM="$BUILT_DIR/$BUILT_STEM.cwasm"

    require_artifact "$BUILT_OBJECT"
    require_artifact "$BUILT_SO"
    require_artifact "$BUILT_WASM"
    require_artifact "$BUILT_CWASM"
    test "$(find "$BUILT_DIR" -maxdepth 1 -type f | wc -l)" \
        -eq "$BUILT_FILE_COUNT" || \
        fail "build emitted an unexpected artifact set in $BUILT_DIR"
    require_magic elf "$BUILT_OBJECT"
    require_magic elf "$BUILT_SO"
    require_magic wasm "$BUILT_WASM"
    require_magic cwasm "$BUILT_CWASM"
    wasm-validate --enable-threads "$BUILT_WASM"
}

validate_work_behavior() {
    WORK_ARTIFACT=$1
    WORK_LABEL=$2
    "$WASM_DIRECT" run \
        --namespace build \
        --name success \
        --wasm wasmtime \
        "$WORK_ARTIFACT"
    "$WASM_DIRECT" bench \
        --namespace build \
        --name success \
        --oneshot \
        --wasm wasmtime \
        "$WORK_ARTIFACT"
    expect_refused "$RUN_ROOT/$WORK_LABEL-failure.log" \
        "$WASM_DIRECT" run \
        --namespace build \
        --name failure \
        --wasm wasmtime \
        "$WORK_ARTIFACT"
    expect_refused "$RUN_ROOT/$WORK_LABEL-missing.log" \
        "$WASM_DIRECT" run \
        --namespace build \
        --name absent \
        --wasm wasmtime \
        "$WORK_ARTIFACT"
}

validate_conversion() {
    LANE_NAME=$1
    PROFILE=$2
    SOURCE_ARTIFACT=$3
    SOURCE_STEM=$(basename -- "$SOURCE_ARTIFACT" .poly)
    EXPLICIT_DIR="$RUN_ROOT/explicit-$LANE_NAME-$PROFILE"
    BARE_DIR="$RUN_ROOT/bare-$LANE_NAME-$PROFILE"
    mkdir -p -- "$EXPLICIT_DIR" "$BARE_DIR"

    "$WASM_DIRECT" build \
        --emit so,wasm,cwasm \
        --artifact-dir "$EXPLICIT_DIR" \
        "$SOURCE_ARTIFACT"
    validate_built_artifacts "$EXPLICIT_DIR" "$SOURCE_STEM" 4

    BARE_SOURCE="$BARE_DIR/$SOURCE_STEM.poly"
    cp -- "$SOURCE_ARTIFACT" "$BARE_SOURCE"
    "$WASM_DIRECT" build --emit so,wasm,cwasm "$BARE_SOURCE"
    BUILT_INPUT="$BARE_DIR/$SOURCE_STEM.poly"
    BUILT_OBJECT="$BARE_DIR/$SOURCE_STEM.o"
    BUILT_SO="$BARE_DIR/$SOURCE_STEM.so"
    BUILT_WASM="$BARE_DIR/$SOURCE_STEM.wasm"
    BUILT_CWASM="$BARE_DIR/$SOURCE_STEM.cwasm"
    require_artifact "$BUILT_INPUT"
    validate_built_artifacts "$BARE_DIR" "$SOURCE_STEM" 5

    cmp "$EXPLICIT_DIR/$SOURCE_STEM.o" "$BUILT_OBJECT"
    cmp "$EXPLICIT_DIR/$SOURCE_STEM.so" "$BUILT_SO"
    cmp "$EXPLICIT_DIR/$SOURCE_STEM.wasm" "$BUILT_WASM"
    cmp "$EXPLICIT_DIR/$SOURCE_STEM.cwasm" "$BUILT_CWASM"

    # A native PolyASM image is tied to the fixed memory reservation made by
    # the lane that emitted it and is deliberately refused as a bare `.so`.
    # Enter the container so the lane emits, loads and executes that native
    # image inside the reservation whose address it compiled.
    validate_work_behavior \
        "$SOURCE_ARTIFACT" \
        "$LANE_NAME-$PROFILE-poly"
    validate_work_behavior \
        "$EXPLICIT_DIR/$SOURCE_STEM.wasm" \
        "$LANE_NAME-$PROFILE-wasm"
    validate_work_behavior \
        "$EXPLICIT_DIR/$SOURCE_STEM.cwasm" \
        "$LANE_NAME-$PROFILE-cwasm"
}

cd -- "$REPO_ROOT"
mkdir -p -- "$VALIDATION_ROOT" "$TARGET_DIR" "$ARTIFACT_DIR"
RUN_ROOT=$(mktemp -d "$VALIDATION_ROOT/wasm-build.XXXXXX")

cleanup() {
    CLEANUP_STATUS=$?
    if [ "$CLEANUP_STATUS" -eq 0 ]; then
        case "$RUN_ROOT" in
            "$VALIDATION_ROOT"/wasm-build.*) rm -rf -- "$RUN_ROOT" ;;
            *) fail "unsafe validation cleanup path: $RUN_ROOT" ;;
        esac
    else
        printf 'machine-wasm build artifacts retained at %s\n' \
            "$RUN_ROOT" >&2
    fi
}
trap cleanup EXIT HUP INT TERM

export CARGO_INCREMENTAL=0

printf '%s\n' '== machine-wasm standalone work ABI =='
env CARGO_TARGET_DIR="$TARGET_DIR" \
    POLYTIME_MACHINE_WASM_ARTIFACT="$STANDALONE_ARTIFACT" \
    cargo test --locked \
    --package polytime-machine-wasm \
    --no-default-features \
    --test direct
require_artifact "$STANDALONE_ARTIFACT"
require_magic wasm "$STANDALONE_ARTIFACT"
wasm-validate --enable-threads "$STANDALONE_ARTIFACT"

printf '%s\n' '== wasm-direct build and Wasmtime command boundary =='
env CARGO_TARGET_DIR="$TARGET_DIR" \
    cargo build --locked \
    --package polytime-frontend-llvm \
    --features std,tracing \
    --bin polyasm-llvm-emit
LLVM_EMITTER="$TARGET_DIR/debug/polyasm-llvm-emit"
test -x "$LLVM_EMITTER" || fail "missing LLVM PolyASM emitter $LLVM_EMITTER"

env CARGO_TARGET_DIR="$TARGET_DIR" \
    cargo build --locked \
    --package wasm-direct \
    --no-default-features \
    --features bench,dylib-polytime,dylib-wasm-wasmtime
test -x "$WASM_DIRECT" || fail "missing wasm-direct binary $WASM_DIRECT"

"$WASM_DIRECT" run --wasm wasmtime "$STANDALONE_ARTIFACT"
"$WASM_DIRECT" bench --wasm wasmtime --oneshot "$STANDALONE_ARTIFACT"

for LANE_NAME in cranelift llvm; do
    for PROFILE in debug release; do
        printf '== .poly build matrix: %s rustc, %s ==\n' \
            "$LANE_NAME" "$PROFILE"
        build_guest "$LANE_NAME" "$PROFILE"
        validate_conversion "$LANE_NAME" "$PROFILE" "$GUEST_ARTIFACT"
    done
done

printf '%s\n' '== malformed PolyASM transaction refusal =='
BAD_SOURCE="$RUN_ROOT/malformed.poly"
BAD_OUTPUT="$RUN_ROOT/malformed-output"
printf '%s\n' 'this is not a PolyASM container' >"$BAD_SOURCE"
mkdir -p -- "$BAD_OUTPUT"
expect_refused "$RUN_ROOT/malformed.log" \
    "$WASM_DIRECT" build \
    --emit so,wasm,cwasm \
    --artifact-dir "$BAD_OUTPUT" \
    "$BAD_SOURCE"
if find "$BAD_OUTPUT" -mindepth 1 -print -quit | grep -q .; then
    fail 'a refused build left a partial artifact'
fi

printf '%s\n' 'machine-wasm build, direct run, and bench validation passed.'
