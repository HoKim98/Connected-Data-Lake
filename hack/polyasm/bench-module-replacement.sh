#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -euo pipefail

function usage() {
    cat >&2 <<'EOF'
Usage: bench-module-replacement.sh PROFILE PACKAGE [PACKAGE...]

Build the guest packages `just bench-module` benchmarks for the compiler-owned
`polyasm-unknown-unknown` target in place of the Wasm one, then decode each
`.poly` module the build produced.

`just bench-module` drives the criterion engine set in
`crates/wasm-direct/src/bench.rs`, which loads native and Wasm modules only and
refuses a `.poly` module by name. This command is that build's PolyASM
counterpart: the same package selection, the same profile, the compiler-owned
target replacing the Wasm one. It measures nothing and prints no timing.
EOF
    exit 64
}

if [ "$#" -lt 2 ]; then
    usage
fi

PROFILE="$1"
shift

REPOSITORY_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd -- "${REPOSITORY_ROOT}"

# Cargo names the directory after the profile, except for the two aliases it
# resolves onto the built-in ones.
case "${PROFILE}" in
    dev | test) PROFILE_DIRECTORY='debug' ;;
    bench) PROFILE_DIRECTORY='release' ;;
    *) PROFILE_DIRECTORY="${PROFILE}" ;;
esac

TARGET_DIRECTORY="${REPOSITORY_ROOT}/target/bench-module-replacement"
MODULE_DIRECTORY="${TARGET_DIRECTORY}/polyasm-unknown-unknown/${PROFILE_DIRECTORY}"
POLYTIME="${REPOSITORY_ROOT}/target/debug/polytime"

PACKAGE_ARGUMENTS=()
for PACKAGE in "$@"; do
    PACKAGE_ARGUMENTS+=('--package' "${PACKAGE}")
done

# Build the unchanged guests for the compiler-owned target. Only the linked
# stage1 toolchain knows it, so name it instead of relying on a directory
# override the caller may not have set.
cargo +polyasm-stage1 build --locked \
    --profile "${PROFILE}" \
    --target 'polyasm-unknown-unknown' \
    --target-dir "${TARGET_DIRECTORY}" \
    "${PACKAGE_ARGUMENTS[@]}"

# Build the runtime that reads them.
cargo build --locked \
    --package 'polyasm-cli' \
    --no-default-features \
    --features 'hosted,jit,pinned-memory' \
    --bin 'polytime'

for PACKAGE in "$@"; do
    MODULE="${MODULE_DIRECTORY}/${PACKAGE//-/_}.poly"
    if [ ! -s "${MODULE}" ]; then
        echo "Error: a PolyASM replacement module is missing or empty: ${MODULE}" >&2
        exit 1
    fi
    "${POLYTIME}" validate "${MODULE}"
    "${POLYTIME}" inspect "${MODULE}"
    echo "PolyASM bench-module replacement built: ${PACKAGE}"
done
