#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -u -o pipefail

# Checks every feature configuration `wasm-direct-core` admits.
#
# A configuration a build never turns on is a configuration whose feature
# graph no compiler has ever answered for, and the ones this list names have
# each broken at least once with a `dep:` the code calls and the manifest
# does not carry. Naming them here is what keeps the answer.
#
# `runtime` alone is absent on purpose: `crates/wasm-direct-core/src/edma/mod.rs`
# refuses it with a `compile_error!` that says which eDMA a target admits,
# because a Cargo feature carries no target predicate and every backend does.
#
# `--all-features` is the last entry. Every feature named above leaves some
# other feature off, so a line reached only when two of them are on at once is
# reached by none of them; `compiler` and `dylib-wasm-wamr` are two such, and
# each carried a line that had never been compiled. It is a configuration no
# release ships, which is exactly why nothing else answers for it.

export TMPDIR="${TMPDIR:-/mnt/build/tmp}"
cd "$(dirname "$0")/../.."

CONFIGS=(
    ''
    'alloc'
    'std'
    'sys'
    'threads'
    'mmap'
    'nvme'
    'pci'
    'hw'
    'tracing'
    'edma-blocking'
    'edma-io-uring'
    'edma-tokio'
    'edma-full'
    'epipe-full'
    'builtins-full'
    'dylib-native'
    'dylib-wasm-wasmtime'
    'dylib-wasm-wasmer'
    'standalone'
    '--all-features'
)

LOGS="${TMPDIR}/wasm-direct-core-features"
mkdir -p "${LOGS}"

failing=0
index=0
for config in "${CONFIGS[@]}"; do
    index=$((index + 1))
    log="${LOGS}/${index}.log"
    case "${config}" in
    '') args=(--no-default-features) ;;
    --*) args=("${config}") ;;
    *) args=(--no-default-features --features "${config}") ;;
    esac
    timeout 3000 cargo check --package wasm-direct-core \
        "${args[@]}" >"${log}" 2>&1
    code="$?"
    printf '%2d exit=%d %s\n' "${index}" "${code}" "${config:-<none>}"
    test "${code}" -eq 0 || {
        failing=$((failing + 1))
        printf '   log: %s\n' "${log}"
    }
done

printf 'FAILING=%d of %d\n' "${failing}" "${#CONFIGS[@]}"
exit "${failing}"
