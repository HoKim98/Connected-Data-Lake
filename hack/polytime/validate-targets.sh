#!/usr/bin/env bash

# Every active PolyASM/Polytime target is judged here against its own tests
# and, where the tests use an outside authority, against that authority.  The
# dedicated compiler proof suite runs separately in validate-auto-traits.sh;
# this gate also builds and decodes its evidence guest through the compiler
# proof lane so CUDA, DPA, PTX, P4, architecture and clock admissions cannot
# disappear from the target-wide run.  Fresh LLVM performance and proof
# guests separately supply the broad and entry-specific JIT subjects.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
readonly REPO_ROOT
readonly CARGO_COMMAND="${CARGO:-cargo}"
readonly POLYASM_TOOLCHAIN="${POLYASM_LLVM_TOOLCHAIN:-polyasm-stage1-llvm}"
readonly POLYASM_PROOF_TOOLCHAIN="${POLYASM_PROOF_TOOLCHAIN:-polyasm-stage1}"
readonly POLYASM_TARGET="${POLYASM_VALIDATION_TARGET:-polyasm32-unknown-unknown}"
readonly COMMAND_TIMEOUT="${POLYTIME_VALIDATION_TIMEOUT_SECONDS:-7200}"
readonly ENCODED_RUSTFLAGS_SEPARATOR=$'\037'

resolve_target_dir() {
    if [[ -n "${POLYTIME_VALIDATION_TARGET_DIR:-}" ]]; then
        printf '%s\n' "$POLYTIME_VALIDATION_TARGET_DIR"
        return 0
    fi
    timeout --foreground "$COMMAND_TIMEOUT" "$CARGO_COMMAND" metadata \
        --manifest-path "$REPO_ROOT/Cargo.toml" \
        --locked \
        --offline \
        --no-deps \
        --format-version 1 | \
        python3 -c \
            'import json, sys; print(json.load(sys.stdin)["target_directory"])'
}

TARGET_DIR="$(resolve_target_dir)"
readonly TARGET_DIR
readonly LOG_DIR="$TARGET_DIR/polytime-validation-logs"
readonly GUEST_PARENT="${POLYTIME_VALIDATION_GUEST_ROOT:-$TARGET_DIR/polytime-validation-guests}"

fail() {
    printf 'polytime target validation refused: %s\n' "$*" >&2
    exit 1
}

case "$COMMAND_TIMEOUT" in
    '' | *[!0-9]*)
        fail 'POLYTIME_VALIDATION_TIMEOUT_SECONDS must be a positive integer'
        ;;
esac
test "$COMMAND_TIMEOUT" -gt 0 || \
    fail 'POLYTIME_VALIDATION_TIMEOUT_SECONDS must be greater than zero'

mkdir -p -- "$LOG_DIR" "$GUEST_PARENT"
GUEST_RUN_DIR="$(
    mktemp -d "$GUEST_PARENT/polytime-target-guests.XXXXXX"
)"
readonly GUEST_RUN_DIR
readonly EVIDENCE_TARGET_DIR="$GUEST_RUN_DIR/evidence-target"
readonly JIT_TARGET_DIR="$GUEST_RUN_DIR/jit-target"

cleanup() {
    local command_status=$?
    if [[ "$command_status" -eq 0 ]]; then
        if [[ -d "$GUEST_RUN_DIR" \
            && "$GUEST_RUN_DIR" == "$GUEST_PARENT"/polytime-target-guests.* ]]
        then
            rm -rf -- "$GUEST_RUN_DIR"
        fi
    else
        printf 'guest artifacts retained at %s\n' "$GUEST_RUN_DIR" >&2
    fi
}
trap cleanup EXIT

export CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="$TARGET_DIR"
export RUST_BACKTRACE=1
export RUST_LOG="${RUST_LOG:-warn}"

run_logged() {
    local label=$1
    shift
    local log="$LOG_DIR/$label.log"
    local command_status

    printf '== %s ==\n' "$label"
    if timeout --foreground "$COMMAND_TIMEOUT" "$@" >"$log" 2>&1; then
        printf 'passed: %s\n' "$label"
        return 0
    else
        command_status=$?
    fi
    printf 'failed: %s (status %s, log %s)\n' \
        "$label" "$command_status" "$log" >&2
    tail -n 240 -- "$log" >&2 || true
    return "$command_status"
}

require_artifact() {
    local artifact=$1
    test -s "$artifact" || fail "missing or empty artifact $artifact"
}

run_test_group() {
    local label=$1
    shift
    local -a package_arguments=()
    local package

    for package in "$@"; do
        package_arguments+=(--package "$package")
    done
    run_logged "tests-$label" \
        "$CARGO_COMMAND" test \
        --manifest-path "$REPO_ROOT/Cargo.toml" \
        --locked \
        --offline \
        --all-features \
        "${package_arguments[@]}"
}

cd -- "$REPO_ROOT"

readonly -a REQUIRED_COMMANDS=(
    aarch64-linux-gnu-as
    aarch64-linux-gnu-gcc
    aarch64-linux-gnu-ld
    cargo
    clang
    iverilog
    ip
    lli
    llvm-mc
    ptxas
    python3
    qemu-aarch64
    qemu-riscv64
    riscv64-linux-gnu-as
    riscv64-linux-gnu-gcc
    riscv64-linux-gnu-ld
    rustc
    rustup
    sudo
    tail
    timeout
    verilator
    vvp
    wasm-validate
    yosys
)

printf '%s\n' '== target authority preflight =='
command -v "$CARGO_COMMAND" >/dev/null 2>&1 || \
    fail "configured Cargo command is absent: $CARGO_COMMAND"
for required_command in "${REQUIRED_COMMANDS[@]}"; do
    command -v "$required_command" >/dev/null 2>&1 || \
        fail "required command is absent: $required_command"
done
[[ "$(uname -s)" == Linux ]] || \
    fail 'the authoritative Linux eBPF verifier requires Linux'
run_logged passwordless-sudo sudo -n true
run_logged polyasm-toolchain \
    rustup run "$POLYASM_TOOLCHAIN" rustc \
    --target "$POLYASM_TARGET" \
    --print cfg
run_logged polyasm-proof-toolchain \
    rustup run "$POLYASM_PROOF_TOOLCHAIN" rustc \
    --target "$POLYASM_TARGET" \
    --print cfg

# The compiler is a host program as well as a producer of target programs.
# Cross-checking only type-checks the foreign half and leaves every syscall,
# allocator and portable runtime path unentered, so both non-x86 hosts run the
# facade's complete test set under their own Linux userspace here.
run_logged host-aarch64-runtime \
    env \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=qemu-aarch64 -L /usr/aarch64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target aarch64-unknown-linux-gnu \
    --package polytime \
    --all-features
run_logged host-riscv64-runtime \
    env \
    CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc \
    "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUNNER=qemu-riscv64 -L /usr/riscv64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target riscv64gc-unknown-linux-gnu \
    --package polytime \
    --all-features
run_logged machine-host-aarch64-runtime \
    env \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=qemu-aarch64 -L /usr/aarch64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target aarch64-unknown-linux-gnu \
    --package polytime-machine-host \
    --all-features
run_logged machine-host-riscv64-runtime \
    env \
    CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc \
    "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUNNER=qemu-riscv64 -L /usr/riscv64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target riscv64gc-unknown-linux-gnu \
    --package polytime-machine-host \
    --all-features
# Native instruction execution alone does not prove that the object boundary
# preserves those instructions.  The dylib layer owns each target's ELF
# machine identifier, relocations, TLS sequence and linker invocation, so run
# its complete suite in the same foreign userspaces as the emitters.
run_logged dylib-polytime-aarch64-runtime \
    env \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=qemu-aarch64 -L /usr/aarch64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target aarch64-unknown-linux-gnu \
    --package wasm-direct-dylib-polytime \
    --all-features
run_logged dylib-polytime-aarch64-no-default-runtime \
    env \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=qemu-aarch64 -L /usr/aarch64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target aarch64-unknown-linux-gnu \
    --package wasm-direct-dylib-polytime \
    --no-default-features
run_logged dylib-polytime-riscv64-runtime \
    env \
    CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc \
    "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUNNER=qemu-riscv64 -L /usr/riscv64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target riscv64gc-unknown-linux-gnu \
    --package wasm-direct-dylib-polytime \
    --all-features
run_logged dylib-polytime-riscv64-no-default-runtime \
    env \
    CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc \
    "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUNNER=qemu-riscv64 -L /usr/riscv64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target riscv64gc-unknown-linux-gnu \
    --package wasm-direct-dylib-polytime \
    --no-default-features
run_logged host-aarch64-filesystem \
    env \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER=qemu-aarch64 -L /usr/aarch64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target aarch64-unknown-linux-gnu \
    --package wasm-direct-core \
    --features builtins-fs,edma-blocking,runtime,std \
    --test fs
run_logged host-riscv64-filesystem \
    env \
    CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc \
    "CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUNNER=qemu-riscv64 -L /usr/riscv64-linux-gnu" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --target riscv64gc-unknown-linux-gnu \
    --package wasm-direct-core \
    --features builtins-fs,edma-blocking,runtime,std \
    --test fs
grep -Fx 'target_abi="polyasm"' "$LOG_DIR/polyasm-toolchain.log" \
    >/dev/null || fail "$POLYASM_TARGET is not a PolyASM target"
grep -Fx 'target_arch="polyasm"' "$LOG_DIR/polyasm-toolchain.log" \
    >/dev/null || fail "$POLYASM_TARGET has the wrong architecture"
grep -Fx 'target_abi="polyasm"' "$LOG_DIR/polyasm-proof-toolchain.log" \
    >/dev/null || fail "$POLYASM_TARGET is absent from the proof toolchain"
POLYASM_POINTER_WIDTH="$(
    sed -n 's/^target_pointer_width="\([0-9][0-9]*\)"$/\1/p' \
        "$LOG_DIR/polyasm-proof-toolchain.log"
)"
readonly POLYASM_POINTER_WIDTH
case "$POLYASM_POINTER_WIDTH" in
    32 | 64) ;;
    *) fail "$POLYASM_TARGET has no supported pointer-width contract" ;;
esac

readonly METADATA="$LOG_DIR/metadata.json"
readonly METADATA_LOG="$LOG_DIR/metadata.log"
readonly PACKAGE_LIST="$LOG_DIR/packages.list"
readonly BENCH_PACKAGE_LIST="$LOG_DIR/bench-packages.list"
printf '%s\n' '== active package and benchmark census =='
if ! timeout --foreground "$COMMAND_TIMEOUT" \
    "$CARGO_COMMAND" metadata \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --no-deps \
    --format-version 1 >"$METADATA" 2>"$METADATA_LOG"
then
    tail -n 240 -- "$METADATA_LOG" >&2 || true
    fail 'Cargo metadata could not be read'
fi
python3 - "$METADATA" "$PACKAGE_LIST" "$BENCH_PACKAGE_LIST" <<'PY'
import json
import sys

metadata_path, package_path, bench_path = sys.argv[1:]
with open(metadata_path, encoding="utf-8") as metadata_file:
    metadata = json.load(metadata_file)

required = {
    "polyasm",
    "polyasm-format",
    "polytime",
    "polytime-backend-aot",
    "polytime-backend-interpret",
    "polytime-backend-jit",
    "polytime-backend-pulley",
    "polytime-core",
    "polytime-frontend-c",
    "polytime-frontend-cranelift",
    "polytime-frontend-llvm",
    "polytime-machine-dpu",
    "polytime-machine-ebpf",
    "polytime-machine-gpu",
    "polytime-machine-host",
    "polytime-machine-npu",
    "polytime-machine-polyasm",
    "polytime-machine-ubpf",
    "polytime-machine-verilog",
    "polytime-machine-wasm",
    "polytime-plugin-bounds",
    "polytime-plugin-cost",
    "polytime-plugin-fuel",
    "polytime-plugin-loops",
}
packages = sorted(
    (
        package
        for package in metadata["packages"]
        if package["name"] in {"polyasm", "polyasm-format"}
        or package["name"].startswith("polytime")
    ),
    key=lambda package: package["name"],
)
names = {package["name"] for package in packages}
missing = sorted(required - names)
if missing:
    raise SystemExit("required packages absent: " + ", ".join(missing))
for package in packages:
    if package["features"].get("default") != []:
        raise SystemExit(
            f"{package['name']} has a non-empty default feature set"
        )
    if "std" not in package["features"]:
        raise SystemExit(f"{package['name']} has no optional std feature")

bench_packages = sorted(
    package["name"]
    for package in packages
    if any("bench" in target["kind"] for target in package["targets"])
)
if not bench_packages:
    raise SystemExit("no PolyASM/Polytime benchmark targets were found")

with open(package_path, "w", encoding="utf-8") as package_file:
    package_file.write("".join(f"{package['name']}\n" for package in packages))
with open(bench_path, "w", encoding="utf-8") as bench_file:
    bench_file.write("".join(f"{name}\n" for name in bench_packages))
PY

mapfile -t TARGET_PACKAGES <"$PACKAGE_LIST"
mapfile -t BENCH_PACKAGES <"$BENCH_PACKAGE_LIST"
test "${#TARGET_PACKAGES[@]}" -gt 0 || fail 'the target package census is empty'
test "${#BENCH_PACKAGES[@]}" -gt 0 || fail 'the benchmark census is empty'
printf 'packages: %s\n' "${#TARGET_PACKAGES[@]}"
printf 'benchmark packages: %s\n' "${#BENCH_PACKAGES[@]}"

readonly -a TEST_PACKAGES=(
    polyasm
    polyasm-format
    polytime
    polytime-backend-aot
    polytime-backend-interpret
    polytime-backend-jit
    polytime-backend-pulley
    polytime-core
    polytime-frontend-c
    polytime-frontend-cranelift
    polytime-frontend-llvm
    polytime-machine-dpu
    polytime-machine-ebpf
    polytime-machine-gpu
    polytime-machine-host
    polytime-machine-npu
    polytime-machine-polyasm
    polytime-machine-ubpf
    polytime-machine-verilog
    polytime-machine-wasm
    polytime-plugin-bounds
    polytime-plugin-cost
    polytime-plugin-fuel
    polytime-plugin-loops
)
readonly TESTED_PACKAGE_LIST="$LOG_DIR/tested-packages.list"
printf '%s\n' "${TEST_PACKAGES[@]}" >"$TESTED_PACKAGE_LIST"
python3 - "$PACKAGE_LIST" "$TESTED_PACKAGE_LIST" <<'PY'
import sys

actual_path, classified_path = sys.argv[1:]
with open(actual_path, encoding="utf-8") as actual_file:
    actual = {line.strip() for line in actual_file if line.strip()}
with open(classified_path, encoding="utf-8") as classified_file:
    classified_lines = [
        line.strip() for line in classified_file if line.strip()
    ]
classified = set(classified_lines)
if len(classified) != len(classified_lines):
    raise SystemExit("the target test classification contains a duplicate")
if actual != classified:
    missing = sorted(actual - classified)
    stale = sorted(classified - actual)
    raise SystemExit(
        "target package classification drifted; unclassified="
        + ",".join(missing)
        + "; absent="
        + ",".join(stale)
    )
PY

printf '%s\n' '== empty-default library contracts =='
for package in "${TARGET_PACKAGES[@]}"; do
    run_logged "no-default-$package" \
        "$CARGO_COMMAND" check \
        --manifest-path "$REPO_ROOT/Cargo.toml" \
        --locked \
        --offline \
        --package "$package" \
        --lib \
        --no-default-features
done

run_logged llvm-polyasm-emitter \
    "$CARGO_COMMAND" build \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --package polytime-frontend-llvm \
    --bin polyasm-llvm-emit \
    --features std,tracing
readonly LLVM_EMITTER="$TARGET_DIR/debug/polyasm-llvm-emit"
test -x "$LLVM_EMITTER" || fail "the current LLVM emitter is absent: $LLVM_EMITTER"

readonly PROOF_RUSTFLAGS_SUFFIX="${POLYASM_TARGET^^}"
readonly PROOF_RUSTFLAGS_NAME="CARGO_TARGET_${PROOF_RUSTFLAGS_SUFFIX//-/_}_RUSTFLAGS"
readonly PROOF_RUSTFLAGS_VALUE="${!PROOF_RUSTFLAGS_NAME-} -Zcodegen-backend=cranelift"
PROOF_ENVIRONMENT=(
    "CARGO_TARGET_DIR=$EVIDENCE_TARGET_DIR"
    "$PROOF_RUSTFLAGS_NAME=$PROOF_RUSTFLAGS_VALUE"
)
if [[ -v CARGO_ENCODED_RUSTFLAGS ]]; then
    PROOF_ENVIRONMENT+=(
        "CARGO_ENCODED_RUSTFLAGS=${CARGO_ENCODED_RUSTFLAGS}${CARGO_ENCODED_RUSTFLAGS:+$ENCODED_RUSTFLAGS_SEPARATOR}-Zcodegen-backend=cranelift"
    )
elif [[ -v RUSTFLAGS ]]; then
    PROOF_ENVIRONMENT+=(
        "RUSTFLAGS=${RUSTFLAGS}${RUSTFLAGS:+ }-Zcodegen-backend=cranelift"
    )
fi
run_logged cuda-dpa-ptx-p4-clock-evidence \
    env \
    "${PROOF_ENVIRONMENT[@]}" \
    "$CARGO_COMMAND" "+$POLYASM_PROOF_TOOLCHAIN" build \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --package polyasm-demo-guest \
    --target "$POLYASM_TARGET" \
    --lib \
    --no-default-features
readonly EVIDENCE_GUEST="$EVIDENCE_TARGET_DIR/$POLYASM_TARGET/debug/polyasm_demo_guest.poly"
require_artifact "$EVIDENCE_GUEST"
run_logged polyasm-evidence-validator \
    "$CARGO_COMMAND" build \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --package polyasm-demo-guest \
    --features std \
    --bin polyasm-demo-validate
readonly EVIDENCE_VALIDATOR="$TARGET_DIR/debug/polyasm-demo-validate"
test -x "$EVIDENCE_VALIDATOR" || \
    fail "the evidence validator is absent: $EVIDENCE_VALIDATOR"
run_logged cuda-dpa-ptx-p4-clock-metadata \
    "$EVIDENCE_VALIDATOR" "$EVIDENCE_GUEST" "$POLYASM_POINTER_WIDTH"

# The artifact-driven judges are ignored in an ordinary `cargo test` because
# they deliberately refuse to pass without a real compiler product.  Name the
# fresh evidence image explicitly so none of those gates remains skipped in
# this target-wide validation.
run_logged built-polyasm-container-judges \
    env \
    POLYASM_JUDGE_ARTIFACT="$EVIDENCE_GUEST" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --all-features \
    --package polyasm \
    --test container_judge \
    -- \
    --ignored
readonly CENSUS_REPORT="$GUEST_RUN_DIR/census.tsv"
run_logged built-polyasm-census \
    env \
    POLY_CENSUS_LHS="$EVIDENCE_GUEST" \
    POLY_CENSUS_RHS="$EVIDENCE_GUEST" \
    POLY_CENSUS_OUT="$CENSUS_REPORT" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --all-features \
    --package polytime-core \
    --test poly_census \
    -- \
    --ignored
require_artifact "$CENSUS_REPORT"
readonly BODY_CENSUS_REPORT="$GUEST_RUN_DIR/body-census.tsv"
run_logged built-polyasm-body-census \
    env \
    POLY_BODY_CENSUS_IMAGE="$EVIDENCE_GUEST" \
    POLY_BODY_CENSUS_BODIES=polyasm_demo_guest \
    POLY_BODY_CENSUS_OUT="$BODY_CENSUS_REPORT" \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --all-features \
    --package polytime-core \
    --test poly_body_census \
    -- \
    --ignored
require_artifact "$BODY_CENSUS_REPORT"
grep -Eq '^matched[[:space:]]+polyasm_demo_guest[[:space:]]+[1-9][0-9]*$' \
    "$BODY_CENSUS_REPORT" || \
    fail 'the built guest body census matched no demo-guest body'

run_test_group format-polyasm-core \
    polyasm-format \
    polyasm \
    polytime-core
run_logged ebpf-xdp-kernel-attach \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --all-features \
    --package polytime-machine-ebpf \
    --test xdp \
    -- \
    --exact emitted_xdp_pass_canary_attaches_and_detaches_through_bpf_link
run_test_group ebpf-ubpf-official \
    polytime-machine-ebpf \
    polytime-machine-ubpf
run_test_group host-polyasm-wasm \
    polytime-machine-host \
    polytime-machine-polyasm \
    polytime-machine-wasm
run_test_group native-object-boundary \
    wasm-direct-dylib-polytime
run_logged tests-native-object-boundary-no-default \
    "$CARGO_COMMAND" test \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --package wasm-direct-dylib-polytime \
    --no-default-features
run_test_group verilog-icarus-vvp-verilator-yosys \
    polytime-machine-verilog
run_test_group gpu-ptx-dpu \
    polytime-machine-gpu \
    polytime-machine-dpu
run_test_group npu-furiosa polytime-machine-npu
if [[ -n "${POLYTIME_QEMU_TEST_KERNEL:-}" ]]; then
    npu_vm_arguments=(--kernel "$POLYTIME_QEMU_TEST_KERNEL")
    run_logged npu-linux-vm python3 "$SCRIPT_DIR/furiosa-npu/validate-npu-vm.py" \
        "${npu_vm_arguments[@]}"
fi
run_test_group frontends \
    polytime-frontend-c \
    polytime-frontend-cranelift \
    polytime-frontend-llvm
run_test_group non-jit-backends \
    polytime-backend-aot \
    polytime-backend-interpret \
    polytime-backend-pulley

readonly LLVM_RUSTFLAGS_SUFFIX="${POLYASM_TARGET^^}"
readonly LLVM_RUSTFLAGS_NAME="CARGO_TARGET_${LLVM_RUSTFLAGS_SUFFIX//-/_}_RUSTFLAGS"
readonly LLVM_RUSTFLAGS_VALUE="${!LLVM_RUSTFLAGS_NAME-} -Zcodegen-backend=llvm"
JIT_ENVIRONMENT=(
    "CARGO_TARGET_DIR=$JIT_TARGET_DIR"
    "$LLVM_RUSTFLAGS_NAME=$LLVM_RUSTFLAGS_VALUE"
    "POLYASM_LLVM_EMITTER=$LLVM_EMITTER"
)
if [[ -v CARGO_ENCODED_RUSTFLAGS ]]; then
    JIT_ENVIRONMENT+=(
        "CARGO_ENCODED_RUSTFLAGS=${CARGO_ENCODED_RUSTFLAGS}${CARGO_ENCODED_RUSTFLAGS:+$ENCODED_RUSTFLAGS_SEPARATOR}-Zcodegen-backend=llvm"
    )
elif [[ -v RUSTFLAGS ]]; then
    JIT_ENVIRONMENT+=(
        "RUSTFLAGS=${RUSTFLAGS}${RUSTFLAGS:+ }-Zcodegen-backend=llvm"
    )
fi
run_logged llvm-polyasm-jit-guests \
    env \
    "${JIT_ENVIRONMENT[@]}" \
    "$CARGO_COMMAND" "+$POLYASM_TOOLCHAIN" build \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --package polyasm-bench-guest \
    --package polyasm-demo-guest \
    --target "$POLYASM_TARGET" \
    --lib \
    --no-default-features
readonly JIT_GUEST="$JIT_TARGET_DIR/$POLYASM_TARGET/debug/polyasm_bench_guest.poly"
readonly ENTRY_GUEST="$JIT_TARGET_DIR/$POLYASM_TARGET/debug/polyasm_demo_guest.poly"
require_artifact "$JIT_GUEST"
require_artifact "$ENTRY_GUEST"
export POLYTIME_GUEST_POLY="$JIT_GUEST"
export POLYTIME_ENTRY_GUEST_POLY="$ENTRY_GUEST"

run_test_group jit-backend polytime-backend-jit
run_test_group plugins-guards-runtime \
    polytime-plugin-bounds \
    polytime-plugin-cost \
    polytime-plugin-fuel \
    polytime-plugin-loops \
    polytime

ALL_PACKAGE_ARGUMENTS=()
for package in "${TARGET_PACKAGES[@]}"; do
    ALL_PACKAGE_ARGUMENTS+=(--package "$package")
done
run_logged all-feature-all-target-build \
    "$CARGO_COMMAND" check \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --all-features \
    --all-targets \
    "${ALL_PACKAGE_ARGUMENTS[@]}"

BENCH_PACKAGE_ARGUMENTS=()
for package in "${BENCH_PACKAGES[@]}"; do
    BENCH_PACKAGE_ARGUMENTS+=(--package "$package")
done
run_logged executable-benchmark-smoke \
    "$CARGO_COMMAND" bench \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --locked \
    --offline \
    --all-features \
    "${BENCH_PACKAGE_ARGUMENTS[@]}" \
    -- \
    --test

printf '%s\n' 'All PolyASM and Polytime target validations passed.'
