#!/bin/sh

# The compiler-owned `Always` gate.  This runs first from `validate.sh`: it
# proves positive, negative, statement, closure, architecture, and exact-clock
# evidence through rustc, then judges the metadata in every emitted pointer
# width instead of treating a successful Cargo command as sufficient proof.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)
RUST_ROOT="$REPO_ROOT/3rd/contrib/rust"
TOOLCHAIN=${POLYASM_TOOLCHAIN:-polyasm-stage1}
TARGET_DIR=${POLYASM_VALIDATION_TARGET_DIR:-$REPO_ROOT/target/polyasm-validation}
HOST_TARGET_DIR="$TARGET_DIR/host"
DIAGNOSTIC_DIR=$(mktemp -d "${TMPDIR:-/tmp}/polyasm-auto-traits.XXXXXX")

trap 'rm -rf -- "$DIAGNOSTIC_DIR"' EXIT HUP INT TERM

export CARGO_INCREMENTAL=0
export CARGO_TARGET_POLYASM_UNKNOWN_UNKNOWN_RUSTFLAGS="${CARGO_TARGET_POLYASM_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=cranelift"
export CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="${CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=cranelift"
export CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS="${CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=cranelift"

cd -- "$REPO_ROOT"

assert_target_cfg() {
    TARGET=$1
    POINTER_WIDTH=$2
    CFG="$DIAGNOSTIC_DIR/$TARGET.cfg"

    rustc "+$TOOLCHAIN" --target "$TARGET" --print cfg >"$CFG"
    grep -Fx -- 'target_abi="polyasm"' "$CFG" >/dev/null
    grep -Fx -- 'target_arch="polyasm"' "$CFG" >/dev/null
    grep -Fx -- "target_pointer_width=\"$POINTER_WIDTH\"" "$CFG" >/dev/null
    if grep -q '^target_endian=' "$CFG"; then
        exit 1
    fi
}

expect_rejected() {
    EXAMPLE=$1
    shift
    LOG="$DIAGNOSTIC_DIR/$EXAMPLE.log"

    if env CARGO_TARGET_DIR="$TARGET_DIR" \
        cargo "+$TOOLCHAIN" build --locked \
        --package polyasm-demo-guest \
        --no-default-features \
        --target polyasm-unknown-unknown \
        --example "$EXAMPLE" >"$LOG" 2>&1
    then
        exit 1
    fi
    for DIAGNOSTIC in "$@"; do
        grep -F -- "$DIAGNOSTIC" "$LOG" >/dev/null
    done
}

printf '%s\n' '== PolyASM toolchain and target contracts =='
rustc "+$TOOLCHAIN" --version
assert_target_cfg polyasm-unknown-unknown 32
assert_target_cfg polyasm32-unknown-unknown 32
assert_target_cfg polyasm64-unknown-unknown 64

printf '%s\n' '== compiler Always and exact-clock UI suite =='
set --
for TEST_FILE in \
    "$RUST_ROOT"/tests/ui/polyasm/always-*.rs \
    "$RUST_ROOT"/tests/ui/polyasm/static-clock-*.rs
do
    test -f "$TEST_FILE"
    set -- "$@" "${TEST_FILE#"$RUST_ROOT"/}"
done
test "$#" -gt 0
python3 "$RUST_ROOT/x.py" test \
    --stage 1 \
    --target polyasm-unknown-unknown \
    "$@" \
    --force-rerun

printf '%s\n' '== dedicated evidence guest and emitted metadata =='
env CARGO_TARGET_DIR="$HOST_TARGET_DIR" \
    cargo build --locked \
    --package polyasm-demo-guest \
    --features std \
    --bin polyasm-demo-validate
VALIDATOR="$HOST_TARGET_DIR/debug/polyasm-demo-validate"
test -x "$VALIDATOR"

for TARGET in \
    polyasm-unknown-unknown \
    polyasm32-unknown-unknown \
    polyasm64-unknown-unknown
do
    env CARGO_TARGET_DIR="$TARGET_DIR" \
        cargo "+$TOOLCHAIN" build --locked \
        --package polyasm-demo-guest \
        --no-default-features \
        --target "$TARGET" \
        --lib
    env CARGO_TARGET_DIR="$TARGET_DIR" \
        cargo "+$TOOLCHAIN" build --locked \
        --package polyasm-demo-guest \
        --no-default-features \
        --target "$TARGET" \
        --release \
        --lib

    for PROFILE in debug release; do
        ARTIFACT="$TARGET_DIR/$TARGET/$PROFILE/polyasm_demo_guest.poly"
        test -s "$ARTIFACT"
        "$VALIDATOR" "$ARTIFACT"
    done
done

printf '%s\n' '== source-located positive and negative proof refusals =='
# The backticks below are literal compiler-diagnostic punctuation.
# shellcheck disable=SC2016
expect_rejected reject-always \
    'PolyASM cannot prove `Always<EBPF, Ebpf>`' \
    'floating-point values are not admitted by the eBPF/XDP/P4 integer subset'
expect_rejected reject-not-always \
    'PolyASM cannot prove `NotAlways<EBPF, Ebpf>`' \
    'negative evidence would be unsound'
expect_rejected reject-statement \
    'for this statement expression' \
    'floating-point values are not admitted by the eBPF/XDP/P4 integer subset'
expect_rejected reject-clock \
    'with exactly `1` cycles for normalized callable `constant`' \
    'an exact schedule of `2` cycles on `XilinxZynq7000At100Mhz`'

printf '%s\n' '== no_std and std clock/property APIs =='
env CARGO_TARGET_DIR="$HOST_TARGET_DIR" \
    cargo test --locked \
    --package polyasm \
    --no-default-features \
    --all-targets
env CARGO_TARGET_DIR="$HOST_TARGET_DIR" \
    cargo test --locked \
    --package polyasm \
    --features std \
    --all-targets

printf '%s\n' 'PolyASM auto-trait and clock validation passed.'
