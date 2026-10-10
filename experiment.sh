#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail

# Define variables
addr='127.0.0.1:9000'
backlog='128'
benchmark="$(pwd)/benchmark"
edma="io-uring"
expected='256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'
max_workers_gateway="20"
pid_gateway=''
workdir="$(pwd)/target/experiments"

# Build all prerequisites
function _build_all() {
    BENCHMARK_TARGET_DIR="${workdir}" just build-benchmark-artifacts-scenarios
}

# Start an HTTP gateway
function _start_gateway() {
    # Stop an old one
    _stop_gateway

    # Start
    "${workdir}/dynstat" -o "${benchmark}/gateway" -- "${workdir}/wasm-direct" gateway \
        --addr "${addr}" \
        --backlog "${backlog}" \
        --edma-kind "${edma}" \
        --max-local-threads "${max_workers_gateway}" \
        --watcher-dir "${workdir}" 2>"${benchmark}/gateway.log" &
    pid_gateway="$!"

    # Wait
    sleep 1
}

# Stop an HTTP gateway
function _stop_gateway() {
    if [ "x${pid_gateway}" != 'x' ]; then
        kill "${pid_gateway}" || true
        tail --pid="${pid_gateway}" -f /dev/null || true
        pid_gateway=''
    fi
}

# Drop the page cache
function _drop_caches() {
    sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
}

# Match the SHA-256 sum of the standard input with the expected one
function _match() {
    "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
        "${workdir}/dynstat" -o "${benchmark}/match" -- grep -Posq "${expected}"
}

# Filter the dataset on the gateway with the given object kind
function _filter_gateway() {
    _drop_caches
    time "${workdir}/dynstat" -o "${benchmark}/curl" -- curl -X POST "http://${addr}/scenario/log-filter/$1?path=${LOG_DATASET:?set LOG_DATASET in .env}&pattern=ERROR" |
        _match
}

# Filter the dataset through the given local command
function _filter_local() {
    _drop_caches
    time "${workdir}/dynstat" -o "${benchmark}/dd" -- dd if="${LOG_DATASET:?set LOG_DATASET in .env}" bs=64K status=progress |
        "${workdir}/dynstat" -o "${benchmark}/grep" -- "$@" |
        _match
}

# Stop all corresponding processes
function _terminate() {
    _stop_gateway
}

# Register signal handler(s)
trap _terminate SIGINT

# Create a benchmark output directory
mkdir -p "${benchmark}"

# Create a working directory
mkdir -p "${workdir}"

# Build all prerequisites
_build_all
exit

# Start gateway
_start_gateway

# Start benchmarking on: local
# Start benchmarking on: http+native
# Start benchmarking on: http+wasm[wasmtime]
_filter_gateway native
_filter_gateway wasm
_filter_local grep 'ERROR'
_filter_local "${workdir}/wasm-direct-scenario-log-filter-local" 'ERROR'
_filter_gateway native
_filter_gateway wasm

# Terminate
_terminate
