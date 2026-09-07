#!/bin/sh
# shellcheck disable=SC2016

# The compiler-owned `Always` gate.  This runs first from `validate.sh`: it
# proves positive, negative, statement, closure, architecture, and exact-clock
# evidence through rustc, then judges the metadata in every emitted pointer
# width instead of treating a successful Cargo command as sufficient proof.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)
RUST_ROOT="$REPO_ROOT/3rd/contrib/rust"
CRANELIFT_TOOLCHAIN=${POLYASM_CRANELIFT_TOOLCHAIN:-${POLYASM_TOOLCHAIN:-polyasm-stage1}}
LLVM_TOOLCHAIN=${POLYASM_LLVM_TOOLCHAIN:-polyasm-stage1-llvm}
TARGET_DIR=${POLYASM_VALIDATION_TARGET_DIR:-$REPO_ROOT/target/polyasm-validation}
HOST_TARGET_DIR="$TARGET_DIR/host"
CRANELIFT_TARGET_DIR="$TARGET_DIR/cranelift"
LLVM_TARGET_DIR="$TARGET_DIR/llvm"
DIAGNOSTIC_DIR=$(mktemp -d "${TMPDIR:-/tmp}/polyasm-auto-traits.XXXXXX")

trap 'rm -rf -- "$DIAGNOSTIC_DIR"' EXIT HUP INT TERM

export CARGO_INCREMENTAL=0
CRANELIFT_FLAGS_POLYASM="${CARGO_TARGET_POLYASM_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=cranelift"
CRANELIFT_FLAGS_POLYASM32="${CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=cranelift"
CRANELIFT_FLAGS_POLYASM64="${CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=cranelift"
LLVM_FLAGS_POLYASM="${CARGO_TARGET_POLYASM_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=llvm"
LLVM_FLAGS_POLYASM32="${CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=llvm"
LLVM_FLAGS_POLYASM64="${CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS-} -Zcodegen-backend=llvm"
ENCODED_RUSTFLAGS_SEPARATOR=$(printf '\037')

cd -- "$REPO_ROOT"

assert_target_cfg() {
    LANE_NAME=$1
    LANE_TOOLCHAIN=$2
    TARGET=$3
    POINTER_WIDTH=$4
    CFG="$DIAGNOSTIC_DIR/$LANE_NAME-$TARGET.cfg"

    rustc "+$LANE_TOOLCHAIN" --target "$TARGET" --print cfg >"$CFG"
    grep -Fx -- 'target_abi="polyasm"' "$CFG" >/dev/null
    grep -Fx -- 'target_arch="polyasm"' "$CFG" >/dev/null
    grep -Fx -- "target_pointer_width=\"$POINTER_WIDTH\"" "$CFG" >/dev/null
    if grep -q '^target_endian=' "$CFG"; then
        exit 1
    fi
}

lane_cargo() {
    LANE_NAME=$1
    shift
    case "$LANE_NAME" in
        cranelift)
            LANE_TARGET_DIR=$CRANELIFT_TARGET_DIR
            LANE_TOOLCHAIN=$CRANELIFT_TOOLCHAIN
            LANE_BACKEND_FLAG=-Zcodegen-backend=cranelift
            LANE_FLAGS_POLYASM=$CRANELIFT_FLAGS_POLYASM
            LANE_FLAGS_POLYASM32=$CRANELIFT_FLAGS_POLYASM32
            LANE_FLAGS_POLYASM64=$CRANELIFT_FLAGS_POLYASM64
            ;;
        llvm)
            LANE_TARGET_DIR=$LLVM_TARGET_DIR
            LANE_TOOLCHAIN=$LLVM_TOOLCHAIN
            LANE_BACKEND_FLAG=-Zcodegen-backend=llvm
            LANE_FLAGS_POLYASM=$LLVM_FLAGS_POLYASM
            LANE_FLAGS_POLYASM32=$LLVM_FLAGS_POLYASM32
            LANE_FLAGS_POLYASM64=$LLVM_FLAGS_POLYASM64
            ;;
        *)
            exit 1
            ;;
    esac

    if [ "${CARGO_ENCODED_RUSTFLAGS+x}" = x ]; then
        if [ -n "$CARGO_ENCODED_RUSTFLAGS" ]; then
            LANE_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS$ENCODED_RUSTFLAGS_SEPARATOR$LANE_BACKEND_FLAG"
        else
            LANE_ENCODED_RUSTFLAGS=$LANE_BACKEND_FLAG
        fi
        env \
            CARGO_TARGET_DIR="$LANE_TARGET_DIR" \
            CARGO_TARGET_POLYASM_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM" \
            CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM32" \
            CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM64" \
            CARGO_ENCODED_RUSTFLAGS="$LANE_ENCODED_RUSTFLAGS" \
            POLYASM_LLVM_EMITTER="$LLVM_EMITTER" \
            cargo "+$LANE_TOOLCHAIN" "$@"
    elif [ "${RUSTFLAGS+x}" = x ]; then
        env \
            CARGO_TARGET_DIR="$LANE_TARGET_DIR" \
            CARGO_TARGET_POLYASM_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM" \
            CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM32" \
            CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM64" \
            RUSTFLAGS="${RUSTFLAGS}${RUSTFLAGS:+ }$LANE_BACKEND_FLAG" \
            POLYASM_LLVM_EMITTER="$LLVM_EMITTER" \
            cargo "+$LANE_TOOLCHAIN" "$@"
    else
        env \
            CARGO_TARGET_DIR="$LANE_TARGET_DIR" \
            CARGO_TARGET_POLYASM_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM" \
            CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM32" \
            CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS="$LANE_FLAGS_POLYASM64" \
            POLYASM_LLVM_EMITTER="$LLVM_EMITTER" \
            cargo "+$LANE_TOOLCHAIN" "$@"
    fi
}

expect_rejected() {
    LANE_NAME=$1
    TARGET=$2
    PROFILE=$3
    EXAMPLE=$4
    shift 4
    LOG="$DIAGNOSTIC_DIR/$LANE_NAME-$TARGET-$PROFILE-$EXAMPLE.log"

    case "$PROFILE" in
        debug)
            if lane_cargo "$LANE_NAME" build --locked \
                --package polyasm-demo-guest \
                --no-default-features \
                --features compile-fail \
                --target "$TARGET" \
                --example "$EXAMPLE" >"$LOG" 2>&1
            then
                exit 1
            fi
            ;;
        release)
            if lane_cargo "$LANE_NAME" build --locked \
                --package polyasm-demo-guest \
                --no-default-features \
                --features compile-fail \
                --target "$TARGET" \
                --release \
                --example "$EXAMPLE" >"$LOG" 2>&1
            then
                exit 1
            fi
            ;;
        *) exit 1 ;;
    esac
    for DIAGNOSTIC in "$@"; do
        grep -F -- "$DIAGNOSTIC" "$LOG" >/dev/null
    done
}

validate_lane() {
    LANE_NAME=$1
    case "$LANE_NAME" in
        cranelift) LANE_TARGET_DIR=$CRANELIFT_TARGET_DIR ;;
        llvm) LANE_TARGET_DIR=$LLVM_TARGET_DIR ;;
        *) exit 1 ;;
    esac

    # Cargo fingerprints the rustc executable, not a separately replaced
    # codegen-backend dylib. Start the lane from an empty, dedicated target
    # directory so validation cannot accept bytecode emitted by an older
    # backend under the same toolchain name.
    case "$LANE_TARGET_DIR" in
        "$CRANELIFT_TARGET_DIR" | "$LLVM_TARGET_DIR") ;;
        *) exit 1 ;;
    esac
    rm -rf -- "$LANE_TARGET_DIR"

    printf '== dedicated evidence guest: %s rustc ==\n' "$LANE_NAME"
    for TARGET in \
        polyasm-unknown-unknown \
        polyasm32-unknown-unknown \
        polyasm64-unknown-unknown
    do
        for PROFILE in debug release; do
            ARTIFACT="$LANE_TARGET_DIR/$TARGET/$PROFILE/polyasm_demo_guest.poly"
            rm -f -- "$ARTIFACT"
            case "$PROFILE" in
                debug)
                    lane_cargo "$LANE_NAME" build --locked \
                        --package polyasm-demo-guest \
                        --no-default-features \
                        --target "$TARGET" \
                        --lib
                    ;;
                release)
                    lane_cargo "$LANE_NAME" build --locked \
                        --package polyasm-demo-guest \
                        --no-default-features \
                        --target "$TARGET" \
                        --release \
                        --lib
                    ;;
            esac
            test -s "$ARTIFACT"
            case "$TARGET" in
                polyasm-unknown-unknown | polyasm32-unknown-unknown)
                    POINTER_WIDTH=32
                    ;;
                polyasm64-unknown-unknown)
                    POINTER_WIDTH=64
                    ;;
                *) exit 1 ;;
            esac
            "$VALIDATOR" "$ARTIFACT" "$POINTER_WIDTH"
        done
    done

    printf '== source-located proof refusals: %s rustc ==\n' "$LANE_NAME"
    # The backticks below are literal compiler-diagnostic punctuation.
    for TARGET in \
        polyasm-unknown-unknown \
        polyasm32-unknown-unknown \
        polyasm64-unknown-unknown
    do
        for PROFILE in debug release; do
            expect_rejected "$LANE_NAME" "$TARGET" "$PROFILE" reject-always \
                'PolyASM cannot prove `Always<EBPF, Ebpf>`' \
                'floating-point values are not admitted by the eBPF/XDP/P4 integer subset'
            expect_rejected "$LANE_NAME" "$TARGET" "$PROFILE" reject-not-always \
                'PolyASM cannot prove `NotAlways<EBPF, Ebpf>`' \
                'negative evidence would be unsound'
            expect_rejected "$LANE_NAME" "$TARGET" "$PROFILE" reject-statement \
                'for this statement expression' \
                'floating-point values are not admitted by the eBPF/XDP/P4 integer subset'
            expect_rejected "$LANE_NAME" "$TARGET" "$PROFILE" reject-clock \
                'with exactly `1` cycles for normalized callable `constant`' \
                'an exact schedule of `2` cycles on `XilinxZynq7000At100Mhz`'
        done
    done
}

printf '%s\n' '== PolyASM toolchain and target contracts =='
for TOOLCHAIN_LANE in cranelift llvm; do
    case "$TOOLCHAIN_LANE" in
        cranelift) TOOLCHAIN=$CRANELIFT_TOOLCHAIN ;;
        llvm) TOOLCHAIN=$LLVM_TOOLCHAIN ;;
    esac
    rustc "+$TOOLCHAIN" --version
    assert_target_cfg "$TOOLCHAIN_LANE" "$TOOLCHAIN" polyasm-unknown-unknown 32
    assert_target_cfg "$TOOLCHAIN_LANE" "$TOOLCHAIN" polyasm32-unknown-unknown 32
    assert_target_cfg "$TOOLCHAIN_LANE" "$TOOLCHAIN" polyasm64-unknown-unknown 64
done

printf '%s\n' '== current LLVM PolyASM emitter =='
env CARGO_TARGET_DIR="$HOST_TARGET_DIR" \
    cargo build --locked \
    --package polytime-frontend-llvm \
    --features std,tracing \
    --bin polyasm-llvm-emit
LLVM_EMITTER="$HOST_TARGET_DIR/debug/polyasm-llvm-emit"
test -x "$LLVM_EMITTER"

printf '%s\n' '== compiler Always and exact-clock UI suite =='
set --
for TEST_FILE in \
    "$RUST_ROOT"/tests/ui/polyasm/always-*.rs \
    "$RUST_ROOT"/tests/ui/polyasm/manual-evidence-impl.rs \
    "$RUST_ROOT"/tests/ui/polyasm/next-solver-globally.rs \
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

LLVM_SYSROOT=$(rustc "+$LLVM_TOOLCHAIN" --print sysroot)
env POLYASM_LLVM_EMITTER="$LLVM_EMITTER" \
    python3 "$RUST_ROOT/x.py" test \
    --stage 1 \
    --target polyasm-unknown-unknown \
    --compiletest-rustc-args="-Zcodegen-backend=llvm --sysroot $LLVM_SYSROOT" \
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

validate_lane cranelift
validate_lane llvm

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
