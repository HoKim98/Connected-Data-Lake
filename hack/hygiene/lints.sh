#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -u -o pipefail

# Runs clippy over every feature configuration of `wasm-direct-core` and lists
# each `clippy::as_conversions` site under `crates/`.
#
# Each configuration compiles a different feature graph, so a line behind a
# feature compiles under the configurations that turn that feature on.
# `--all-features` compiles the lines that sit behind two features at once.
#
# The target directory belongs to this script, so clippy artifacts stay apart
# from build artifacts.

export TMPDIR="${TMPDIR:-/tmp}"
cd "$(dirname "$0")/../.." || exit

export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/hygiene-lints}"

CONFIGS=(
    '<default>'
    ''
    'alloc'
    'builtins-fs'
    'builtins-full'
    'builtins-pipe'
    'builtins-socket'
    'builtins-time'
    'coroutine'
    'dylib-full'
    'dylib-native'
    'dylib-wasm-wasmer'
    'dylib-wasm-wasmtime'
    'edma-blocking'
    'edma-full'
    'edma-io-uring'
    'edma-tokio'
    'epipe-full'
    'fs'
    'hw'
    'macros'
    'mmap'
    'nvme'
    'opentelemetry-all'
    'panic'
    'pci'
    'standalone'
    'std'
    'std,runtime'
    'sys'
    'threads'
    'tracing'
    'unwind'
    '--all-features'
)

LOGS="${TMPDIR}/wasm-direct-core-lints"
mkdir -p "${LOGS}"
sites="${LOGS}/sites.txt"
: >"${sites}"

failing=0
index=0
for config in "${CONFIGS[@]}"; do
    index=$((index + 1))
    log="${LOGS}/${index}.log"
    case "${config}" in
    '<default>') args=() ;;
    '') args=(--no-default-features) ;;
    --*) args=("${config}") ;;
    *) args=(--no-default-features --features "${config}") ;;
    esac
    timeout 3000 cargo clippy --offline --package wasm-direct-core \
        "${args[@]}" --message-format=short >"${log}" 2>&1
    code="$?"
    grep 'silent `as` conversion' "${log}" | cut -d: -f1-3 \
        | grep '^crates/' >"${log}.sites"
    cat "${log}.sites" >>"${sites}"
    printf '%2d exit=%d as=%-3s %s\n' \
        "${index}" "${code}" "$(wc -l <"${log}.sites")" "${config:-<none>}"
    [ "${code}" -eq 0 ] || {
        failing=$((failing + 1))
        printf '   log: %s\n' "${log}"
    }
done

sort -u "${sites}" >"${sites}.uniq"
printf '\n'
cat "${sites}.uniq"
printf 'SITES=%d\n' "$(wc -l <"${sites}.uniq")"
printf 'FAILING=%d of %d\n' "${failing}" "${#CONFIGS[@]}"
exit "${failing}"
