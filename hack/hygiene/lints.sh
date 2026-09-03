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
# its configurations is ever asked about a cast. A cast that a default
# build never compiles is therefore judged by nothing, which is how
# `sys/device/nvme/controller.rs` carried one behind `feature = "nvme"` with
# nothing to say so. The configurations here are the same ones, because a
# cast is admitted by a feature graph and that list is what names the graphs.
#
# `--all-features` is the last of them, and it names what the other twenty
# cannot. It refused to build until the two lines below were answered:
# `lib.rs` handed `compiler::GlobalGuard::with_unchecked` the `block_on` free
# function where a callee taking no argument was asked for, which reads
# `E0593` under every feature and `E0425` under `compiler` alone because
# `block_on` is itself gated on `runtime`; and `dylib/wamr/linker.rs` called a
# `wamr` builder method that consumes `self` through a `&mut self` receiver,
# which reads `E0507`. Both lines sit behind `compiler` and
# `dylib-wasm-wamr`, and neither feature is reached by any of the other
# twenty, so no judge had ever compiled either one. A configuration nothing
# turns on is a configuration that breaks the moment something does.
#
# Every configuration is asked of the test targets as well as the library,
# which is `--tests`. Without it this script repeated one level up the very
# gap it was written to close: it asked twenty-one feature graphs about a
# cast and not one of them about a test, so ten casts were judged by nothing
# — two in `epipe/runtime.rs` behind `#[cfg(test)]`, seven in `tests/tcp.rs`
# and `tests/fs.rs`, and one in `tests/mmap.rs` that no default build
# compiles. A cast a test writes converts the same values the library's does.
#
# `--benches` is not asked, and that is a statement rather than an omission.
# The bench targets carry `required-features` that only `standalone` and
# `--all-features` satisfy, and under those two they read seven errors in
# `benches/dylib.rs` and `benches/runtime.rs`. Those errors belong to the
# bench harness, which is not what this script judges; naming them here would
# make every future cast answer through a failure that has nothing to do with
# a cast.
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
    '') args=(--no-default-features) ;;
    --*) args=("${config}") ;;
    *) args=(--no-default-features --features "${config}") ;;
    esac
    timeout 3000 cargo clippy --offline --package wasm-direct-core \
        "${args[@]}" --tests --message-format=short >"${log}" 2>&1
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
