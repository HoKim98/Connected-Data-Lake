#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

if [ "$#" -ne 0 ]; then
    echo 'Usage: validate.sh' >&2
    exit 64
fi

###########################################################
#   Locate the repository                                 #
###########################################################

SCRIPT_DIR="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
REPO_ROOT="$(realpath "${SCRIPT_DIR}/../..")"

if [ ! -f "${REPO_ROOT}/Cargo.toml" ] ||
    [ ! -f "${REPO_ROOT}/LANG.md" ]; then
    echo 'Error: failed to locate the PolyASM repository root' >&2
    exit 1
fi

###########################################################
#   Check required validation tools                       #
###########################################################

REQUIRED_COMMANDS=(
    bpftool
    cargo
    clang
    iverilog
    llvm-objdump
    llvm-readelf
    rg
    rustc
    sudo
    uname
    vvp
    wasm-tools
)
MISSING_COMMANDS=()

for COMMAND in "${REQUIRED_COMMANDS[@]}"; do
    if ! command -v "${COMMAND}" >/dev/null 2>&1; then
        MISSING_COMMANDS+=("${COMMAND}")
    fi
done

if [ "${#MISSING_COMMANDS[@]}" -ne 0 ]; then
    echo "Error: missing required validation tools: ${MISSING_COMMANDS[*]}" >&2
    echo 'Install the Rust toolchain selected by rust-toolchain.toml.' >&2
    echo 'Debian/Ubuntu: sudo apt-get install bpftool clang iverilog llvm ripgrep' >&2
    echo 'Rust: cargo install wasm-tools' >&2
    exit 127
fi

if [ "$(uname -s)" != Linux ]; then
    echo 'Error: complete PolyASM validation requires a Linux kernel.' >&2
    exit 77
fi

if ! sudo -n true; then
    echo 'Error: Linux eBPF validation requires non-interactive sudo.' >&2
    exit 77
fi

###########################################################
#   Prepare isolated outputs                              #
###########################################################

TEMP_DIR="$(mktemp -d '/tmp/polyasm-validate.XXXXXXXXXX')"
VALIDATION_HOME="${HOME}"
VALIDATION_PATH="${PATH}"

function cleanup() {
    case "${TEMP_DIR}" in
        '/tmp/polyasm-validate.'*) rm -rf -- "${TEMP_DIR}" ;;
        *) echo 'Error: refusing to remove an unsafe temporary path' >&2 ;;
    esac
}

trap cleanup EXIT
cd "${REPO_ROOT}"

CONTRIB_SHELL_EXTENSION="$(find contrib \
    \( -type f -o -type l \) \
    \( -iname '*.ash' -o -iname '*.bash' -o -iname '*.bat' \
    -o -iname '*.cmd' -o -iname '*.command' -o -iname '*.csh' \
    -o -iname '*.dash' -o -iname '*.elv' \
    -o -iname '*.fish' -o -iname '*.ksh' \
    -o -iname '*.mksh' -o -iname '*.pdksh' -o -iname '*.ps1' \
    -o -iname '*.psd1' -o -iname '*.psm1' -o -iname '*.nu' \
    -o -iname '*.sh' -o -iname '*.tcsh' -o -iname '*.zsh' \
    \) -print -quit)"
CONTRIB_SHELL_SHEBANG="$(rg -l --hidden --no-ignore --glob '*' \
    '\A#!.*[[:space:]/]((a|ba|c|da|k|mk|pd|tc|z)?sh|elvish|fish|nu|oil|osh|powershell|pwsh|xonsh|ysh)([[:space:]]|$)' \
    contrib || true)"
if [ -n "${CONTRIB_SHELL_EXTENSION}" ] || \
    [ -n "${CONTRIB_SHELL_SHEBANG}" ]; then
    echo 'Error: shell scripts are forbidden anywhere under contrib/.' >&2
    [ -z "${CONTRIB_SHELL_EXTENSION}" ] || \
        echo "Extension match: ${CONTRIB_SHELL_EXTENSION}" >&2
    [ -z "${CONTRIB_SHELL_SHEBANG}" ] || \
        echo "Shebang matches:${CONTRIB_SHELL_SHEBANG//$'\n'/$'\n  '}" >&2
    exit 1
fi

function cargo_validate() {
    env -i \
        HOME="${VALIDATION_HOME}" \
        PATH="${VALIDATION_PATH}" \
        TMPDIR="${TEMP_DIR}" \
        cargo "$@"
}

###########################################################
#   Validate Tier 1 examples                              #
###########################################################

cargo_validate build --locked \
    --target 'polyasm-unknown-unknown'

POLYASM_CARGO_ARTIFACT="${REPO_ROOT}/target/polyasm-unknown-unknown/debug/polyasm-cargo-example.poly"
if [ ! -f "${POLYASM_CARGO_ARTIFACT}" ]; then
    echo 'Error: Cargo did not produce the PolyASM target artifact' >&2
    exit 1
fi

POLYASM_CARGO_RUN="$(cargo_validate run --quiet --locked \
    --package 'polyasm-cargo-example' \
    --target 'polyasm-unknown-unknown')"
if [ "${POLYASM_CARGO_RUN}" != 42 ]; then
    echo "Error: PolyASM Cargo example returned ${POLYASM_CARGO_RUN@Q}, expected 42" >&2
    exit 1
fi

POLYASM_CARGO_TEST="$(cargo_validate test --quiet --locked \
    --package 'polyasm-cargo-example' \
    --test 'target' \
    --target 'polyasm-unknown-unknown')"
if [ "${POLYASM_CARGO_TEST}" != 2 ]; then
    echo "Error: PolyASM Cargo target test returned ${POLYASM_CARGO_TEST@Q}, expected 2" >&2
    exit 1
fi

cargo_validate test --locked \
    --package 'polyasm-cli' \
    --no-default-features \
    --features 'hosted,jit,pinned-memory' \
    --test 'tier1'

cargo_validate test --locked \
    --package 'polyasm-cli' \
    --no-default-features \
    --features 'hosted,jit,pinned-memory' \
    --test 'polytime' \
    'generates_and_executes_edma_epipe_hello' \
    -- --exact

cargo_validate test --locked \
    --package 'polyasm-cli' \
    --no-default-features \
    --features 'hosted,jit,pinned-memory' \
    --test 'cargo_recovery'

###########################################################
#   Validate the complete PolyASM workspace               #
###########################################################

cargo_validate fmt \
    --check \
    --package 'polyasm' \
    --package 'polyasm-cargo-example' \
    --package 'polyasm-cli' \
    --package 'polyasm-compiler' \
    --package 'polyasm-frontend' \
    --package 'polyasm-runtime'

for PACKAGE in \
    'polyasm' \
    'polyasm-cargo-example' \
    'polyasm-compiler' \
    'polyasm-frontend' \
    'polyasm-runtime'; do
    cargo_validate test --locked \
        --package "${PACKAGE}" \
        --no-default-features
    cargo_validate test --locked \
        --package "${PACKAGE}" \
        --all-features
done

cargo_validate test --locked \
    --package 'polyasm-cli' \
    --no-default-features \
    --lib
cargo_validate test --locked \
    --package 'polyasm-cli' \
    --all-features

cargo_validate test --locked \
    --package 'polyasm-runtime' \
    --all-features \
    --lib \
    'ebpf::conformance::emitted_tier1_objects_pass_linux_verifier_and_jit_test_run' \
    -- --exact --ignored

cargo_validate bench --locked \
    --package 'polyasm-compiler' \
    --bench 'feriver' \
    --no-default-features

for PACKAGE in \
    'polyasm' \
    'polyasm-cargo-example' \
    'polyasm-cli' \
    'polyasm-compiler' \
    'polyasm-frontend' \
    'polyasm-runtime'; do
    cargo_validate check --locked \
        --package "${PACKAGE}" \
        --target 'wasm32-unknown-unknown' \
        --no-default-features
done

cargo_validate clippy --locked \
    --package 'polyasm' \
    --package 'polyasm-cargo-example' \
    --package 'polyasm-frontend' \
    --all-targets \
    --no-default-features \
    --no-deps \
    -- -D warnings
cargo_validate clippy --locked \
    --package 'polyasm-compiler' \
    --package 'polyasm-runtime' \
    --all-features \
    --all-targets \
    --no-deps \
    -- -D warnings
cargo_validate clippy --locked \
    --package 'polyasm-cli' \
    --all-features \
    --all-targets \
    --no-deps \
    -- -D warnings

echo 'PolyASM validation passed.'
