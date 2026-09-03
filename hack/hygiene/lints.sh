#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -u -o pipefail

# Asks `clippy::as_conversions` of every feature configuration
# `wasm-direct-core` admits.
#
# `features.sh` runs `cargo check`, which calls no clippy lint, so not one of
# its twenty configurations is ever asked about a cast. A cast that a default
# build never compiles is therefore judged by nothing, which is how
# `sys/device/nvme/controller.rs` carried one behind `feature = "nvme"` with
# nothing to say so. The configurations here are the same twenty, because a
# cast is admitted by a feature graph and that list is what names the graphs.
#
# `--all-features` is not among them and cannot be: it does not build, so a
# judge that asked it would answer nothing at all rather than answer twenty
# times.
#
# The target directory is this script's own. Clippy and `cargo check` write
# different artifacts for the same unit, so sharing a directory with a build
# would make each run rebuild what the other just wrote.
#
# Only sites under `crates/` are counted. A build script writes its output
# below the target directory under a hash of the feature set, so the casts in
# the generated `epipe/grammar.rs` appear once per configuration under a path
# that differs every time, which counted one generated cast as eight. A cast
# nobody wrote is also not a cast anybody can name a conversion for.

export TMPDIR="${TMPDIR:-/mnt/build/tmp}"
cd "$(dirname "$0")/../.."

export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/mnt/build/connected-data-lake/hygiene-lints}"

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
    if test -z "${config}"; then
        timeout 3000 cargo clippy --offline --package wasm-direct-core \
            --no-default-features --message-format=short >"${log}" 2>&1
    else
        timeout 3000 cargo clippy --offline --package wasm-direct-core \
            --no-default-features --features "${config}" \
            --message-format=short >"${log}" 2>&1
    fi
    code="$?"
    found="$(grep 'silent `as` conversion' "${log}" | cut -d: -f1-3 \
        | grep -c '^crates/')"
    grep 'silent `as` conversion' "${log}" | cut -d: -f1-3 \
        | grep '^crates/' >>"${sites}"
    printf '%2d exit=%d as=%-3s %s\n' \
        "${index}" "${code}" "${found}" "${config:-<none>}"
    test "${code}" -eq 0 || {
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
