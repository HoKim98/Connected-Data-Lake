#!/bin/sh

# Proves that the machine-wasm output is a standalone submission artifact for
# the public wasm-direct commands, not merely a WebAssembly function fragment
# accepted by an instruction-level test harness.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)
VALIDATION_ROOT=${POLYTIME_VALIDATION_TARGET_DIR:-$REPO_ROOT/target/polytime-validation}
TARGET_DIR="$VALIDATION_ROOT/wasm-direct"
ARTIFACT_DIR="$VALIDATION_ROOT/artifacts"
ARTIFACT="$ARTIFACT_DIR/polytime-machine-wasm.wasm"
WASM_DIRECT="$TARGET_DIR/debug/wasm-direct"

cd -- "$REPO_ROOT"
mkdir -p -- "$ARTIFACT_DIR"

printf '%s\n' '== machine-wasm standalone work ABI =='
env CARGO_TARGET_DIR="$TARGET_DIR" \
    POLYTIME_MACHINE_WASM_ARTIFACT="$ARTIFACT" \
    cargo test --locked \
    --package polytime-machine-wasm \
    --no-default-features \
    --test direct
test -s "$ARTIFACT"

printf '%s\n' '== wasm-direct Wasmtime command boundary =='
env CARGO_TARGET_DIR="$TARGET_DIR" \
    cargo build --locked \
    --package wasm-direct \
    --no-default-features \
    --features bench,dylib-wasm-wasmtime
test -x "$WASM_DIRECT"
"$WASM_DIRECT" run --wasm wasmtime "$ARTIFACT"
"$WASM_DIRECT" bench --wasm wasmtime --oneshot "$ARTIFACT"

printf '%s\n' 'machine-wasm direct run and bench validation passed.'
