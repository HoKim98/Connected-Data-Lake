#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

# Define variables
addr='127.0.0.1:9000'
backlog='128'
benchmark="$(pwd)/benchmark"
edma="io-uring"
max_workers_gateway="20"
pid_gateway=''
workdir="$(pwd)/target/experiments"

# Build all prerequisites
function _build_all() {
    # Build an HTTP server module
    just _cargo_build_artifact "${workdir}" --package wasm-direct-scenario-log-filter-http-server --features std
    just _cargo_build_artifact "${workdir}" --package wasm-direct-scenario-log-filter-http-server --features std --target wasm32-unknown-unknown

    # Build an HTTP gateway
    just _cargo_build_artifact "${workdir}" --package wasm-direct

    # Build a local program
    just _cargo_build_artifact "${workdir}" --package wasm-direct-scenario-log-filter-local

    # Build `dynstat`
    just _cargo_build_artifact "${workdir}" --package dynstat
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


# # "${workdir}/dynstat" -o "${benchmark}/dd" -- dd if=${LOG_DATASET:?set LOG_DATASET in .env} bs=4M iflag=direct status=progress |
# #     "${workdir}/dynstat" -o "${benchmark}/curl" -- curl -X POST -H "Transfer-Encoding: chunked" -T - "http://127.0.0.1:9000/scenario/log-filter/native?pattern=ERROR"  |
# #     "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
# #     "${workdir}/dynstat" -o "${benchmark}/validate" -- grep -Posq '256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'

# # "${workdir}/dynstat" -o "${benchmark}/dd" -- dd if=${LOG_DATASET:?set LOG_DATASET in .env} bs=4M iflag=direct status=progress |
# #     "${workdir}/dynstat" -o "${benchmark}/curl" -- curl -X POST -H "Transfer-Encoding: chunked" -T - "http://127.0.0.1:9000/scenario/log-filter/wasm?pattern=ERROR"  |
# #     "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
# #     "${workdir}/dynstat" -o "${benchmark}/validate" -- grep -Posq '256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'

sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
time "${workdir}/dynstat" -o "${benchmark}/curl" -- curl -X POST "http://127.0.0.1:9000/scenario/log-filter/native?path=${LOG_DATASET:?set LOG_DATASET in .env}&pattern=ERROR"  |
    "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
    "${workdir}/dynstat" -o "${benchmark}/validate" -- grep -Posq '256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'

sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
time "${workdir}/dynstat" -o "${benchmark}/curl" -- curl -X POST "http://127.0.0.1:9000/scenario/log-filter/wasm?path=${LOG_DATASET:?set LOG_DATASET in .env}&pattern=ERROR"  |
    "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
    "${workdir}/dynstat" -o "${benchmark}/validate" -- grep -Posq '256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'

sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
time "${workdir}/dynstat" -o "${benchmark}/dd" -- dd if=${LOG_DATASET:?set LOG_DATASET in .env} bs=64K status=progress |
    "${workdir}/dynstat" -o "${benchmark}/grep" -- grep 'ERROR'  |
    "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
    "${workdir}/dynstat" -o "${benchmark}/validate" -- grep -Posq '256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'

sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
time "${workdir}/dynstat" -o "${benchmark}/dd" -- dd if=${LOG_DATASET:?set LOG_DATASET in .env} bs=64K status=progress |
    "${workdir}/dynstat" -o "${benchmark}/grep" -- "${workdir}/wasm-direct-scenario-log-filter-local" 'ERROR'  |
    "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
    "${workdir}/dynstat" -o "${benchmark}/validate" -- grep -Posq '256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'

sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
time "${workdir}/dynstat" -o "${benchmark}/curl" -- curl -X POST "http://127.0.0.1:9000/scenario/log-filter/native?path=${LOG_DATASET:?set LOG_DATASET in .env}&pattern=ERROR"  |
    "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
    "${workdir}/dynstat" -o "${benchmark}/validate" -- grep -Posq '256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'

sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
time "${workdir}/dynstat" -o "${benchmark}/curl" -- curl -X POST "http://127.0.0.1:9000/scenario/log-filter/wasm?path=${LOG_DATASET:?set LOG_DATASET in .env}&pattern=ERROR"  |
    "${workdir}/dynstat" -o "${benchmark}/sha256sum" -- sha256sum |
    "${workdir}/dynstat" -o "${benchmark}/validate" -- grep -Posq '256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac'

# Terminate
_terminate

# TODO: Ansible 로 자동화 시작!!
# TODO: dynstat SIGINT (kill) 시 하위 작업이 종료되어야 함!

# TODO: 여기서부터 시작
# TODO: 실험: [x] - 여기까지 하면 실험돌릴 수 있음! (CLI 환경은 오늘은 무시)
# TODO: 실험: [x] - CPU 성능 문제 해결
# TODO: 실험: [ ] - 일단 다운받은 데이터로 대충 실험! (20개 동시 요청 벤치마킹) --> log-filter: Thunderbird.log, Windows.log
# TODO: 실험: [ ] - 모수가 적더라도 오늘 내에는 데이터 추출 (1개라도)
# TODO: 실험: [ ] - 문장 교정 (다 할 순 없어도 AI 로 대충 채워넣기는 가능)
# TODO: 실험: [ ] - 수요일(4/1) 중에는 반드시 보고드리기!!!
# TODO: 실험: [ ] - 목요일(4/2) 중에는 Personal Status 와 함께 반드시 보고드리기!!!


# dd if=${LOG_DATASET:?set LOG_DATASET in .env} bs=4M iflag=direct status=progress | curl -X POST -H "Transfer-Encoding: chunked" -T - "http://127.0.0.1:9000/scenario/log-filter/native?pattern=ERROR" | sha256sum
# curl -X POST -H "Transfer-Encoding: chunked" "http://127.0.0.1:9000/scenario/log-filter/native?pattern=ERROR&path=${LOG_DATASET:?set LOG_DATASET in .env}" | sha256sum
