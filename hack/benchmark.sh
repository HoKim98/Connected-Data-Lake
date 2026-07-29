#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

###########################################################
#   Parse environment variables                           #
###########################################################

BENCHMARK_ETH="$(ip route show | grep -P '^default ' | head -n1 | awk '{print $5}')"
BENCHMARK_IP="$(ip addr show dev "${BENCHMARK_ETH}" | grep -Po '^ +inet \K([0-9]{1,3}\.){3}[0-9]{1,3}')"
BENCHMARK_PORT="9000"
INFLUXDB3_PORT="8181"
SLEEP_OVERHEAD="30"
SLEEP_SEC="3"

# Build artifacts
# just 'build-benchmark-artifacts-s3-services'

###########################################################
#   Cleanup                                               #
###########################################################

PID_STORE=''

function create_bucket() {
    # Parse arguments
    declare -g args_create=(
        's3cmd' 'mb' "s3://${BENCHMARK_BUCKET}"
        '--no-ssl'
        '--host' "${BENCHMARK_IP}:${BENCHMARK_PORT}"
        '--host-bucket' "${BENCHMARK_IP}:${BENCHMARK_PORT}"
        '--access_key' "${AWS_ACCESS_KEY_ID}"
        '--secret_key' "${AWS_SECRET_ACCESS_KEY}"
        '--region' "${AWS_REGION}"
        '--force'
        '--quiet'
        '--recursive'
    )

    # Execute
    local cmd="${args_create[@]}"
    echo "\$ ${cmd}"
    ${cmd} || true
}

function cleanup_bucket() {
    # Parse arguments
    declare -g args_cleanup=(
        's3cmd' 'rb' "s3://${BENCHMARK_BUCKET}"
        '--no-ssl'
        '--host' "${BENCHMARK_IP}:${BENCHMARK_PORT}"
        '--host-bucket' "${BENCHMARK_IP}:${BENCHMARK_PORT}"
        '--access_key' "${AWS_ACCESS_KEY_ID}"
        '--secret_key' "${AWS_SECRET_ACCESS_KEY}"
        '--region' "${AWS_REGION}"
        '--force'
        '--quiet'
        '--recursive'
    )

    # Execute
    cmd="${args_cleanup[@]}"
    echo "\$ ${cmd}"
    ${cmd} || true
}

function start_object_store() {
    local storage="$1"

    # Parse arguments
    case "${storage}" in
        'cdl')
            declare -g args_store=(
                'target/experiments/wasm-direct'
                'gateway'
                '--addr' "${BENCHMARK_IP}:${BENCHMARK_PORT}"
                '--cpu-affinity'
                '--edma-kind' 'io-uring'
                '--watcher-dir' './target/experiments'
            )
            ;;
        'minio')
            if ! which minio >/dev/null; then
                echo "* ERROR: 'minio' not found" >&2
                exit 1
            fi
            export MINIO_ROOT_USER="${AWS_ACCESS_KEY_ID}"
            export MINIO_ROOT_PASSWORD="${AWS_SECRET_ACCESS_KEY}"
            declare -g args_store=(
                'minio'
                'server'
                "$(realpath "${FS_LOCAL_ROOT}")"
            )
            ;;
        *)
            echo "* ERROR: Unknown object store: ${storage}" >&2
            exit 1
    esac

    # Parse filename
    local filename_store="${base_dir}/${storage}-${kind}-d${duration}-c${concurrent}"
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'put' ]; then
        local filename_store="${filename_store}-s${size}"
    fi
    local filename_store="${filename_store}.log"

    # Execute
    local cmd="numactl -N 0 ${args_store[@]}"
    echo "\$ ${cmd}"
    ${cmd} >"${filename_store}" 2>&1 &
    PID_STORE="$!"

    # Parse filename
    local filename_stat="${base_dir}/${storage}-${kind}-d${duration}-c${concurrent}"
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'put' ]; then
        local filename_stat="${filename_stat}-s${size}"
    fi
    local filename_stat="${filename_stat}.stat"

    # Start tracking
    pidstat -d -H -l -p "${PID_STORE}" -r -u 1 >"${filename_stat}" 2>&1 &
    PID_STAT="$!"

    # Wait
    sleep "${SLEEP_SEC}"
}

function stop_object_store() {
    # Stop `pidstat`
    if [ "x${PID_STAT}" != 'x' ]; then
        kill "${PID_STAT}" || true
    fi
    PID_STAT=''

    # Stop `object store`
    if [ "x${PID_STORE}" != 'x' ]; then
        kill "${PID_STORE}" || true
    fi
    PID_STORE=''

    # Unmount
    killall fuse-overlayfs 2>/dev/null || true

    # Stop remainings
    reset_object_store
}

function reset_object_store() {
    # Kill
    killall 'minio' 2>/dev/null || true
    killall 'wasm-direct' 2>/dev/null || true
    rm -rf ./data/objects
    
    # Wait
    sleep "${SLEEP_SEC}"
}

trap 'cleanup_bucket; stop_object_store' KILL QUIT

###########################################################
#   Do benchmark                                          #
###########################################################

function benchmark() {
    local doc="$(cat <&0)"
    echo "${doc}" | jq

    # Parse primary arguments
    local kind="$(echo "${doc}" | jq -r '.kind')"
    local concurrent="$(echo "${doc}" | jq -r '.concurrent')"
    local duration="$(echo "${doc}" | jq -r '.duration')"
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'put' ]; then
        local size="$(echo "${doc}" | jq -r '.obj.size')"
    fi
    local storage="$(echo "${doc}" | jq -r '.storage')"

    # Parse filename
    local filename_bench="${base_dir}/${storage}-${kind}-d${duration}-c${concurrent}"
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'put' ]; then
        local filename_bench="${filename_bench}-s${size}"
    fi
    local filename_bench="${filename_bench}.json"

    # Parse InfluxDB URL
    # influxdb="http://${INFLUXDB3_AUTH_TOKEN}@${BENCHMARK_IP}:${INFLUXDB3_PORT}/${INFLUXDB3_BUCKET}/benchmark?storage=${storage}"

    # Parse arguments
    declare -g args_bench=(
        "${kind}"
        '--insecure'
        '--host' "${BENCHMARK_IP}:${BENCHMARK_PORT}"
        '--access-key' "${AWS_ACCESS_KEY_ID}"
        '--secret-key' "${AWS_SECRET_ACCESS_KEY}"
        '--region' "${AWS_REGION}"
        '--bucket' "${BENCHMARK_BUCKET}"
        '--noclear'
        '--concurrent' "${concurrent}"
        '--duration' "${duration}s"
        '--obj.generator' "$(echo "${doc}" | jq -r '.obj.generator')"
        '--disable-multipart'
        # '--disable-sha256-payload'
        # '--influxdb' "${influxdb}"
        '--full'
        '--json'
    )
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'stat' ]; then
        args_bench+=('--objects' "$(echo "${doc}" | jq -r '.obj.count')")
    fi
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'put' ]; then
        args_bench+=('--obj.size' "${size}")
    fi

    # Start
    start_object_store "${storage}"

    # Cleanup the bucket
    cleanup_bucket

    # Sync
    sync

    # Execute
    local cmd="${BENCHMARK_PREFIX} numactl -N 0 warp ${args_bench[@]}"
    echo "\$ ${cmd}"
    ${cmd} >"${filename_bench}"

    # Wait
    sleep "${SLEEP_SEC}"

    # Cleanup the bucket
    cleanup_bucket

    # Stop
    stop_object_store
}

function pipe() {
    local key="$1"
    local values="$2"
    local baseline="$(cat)"

    for value in ${values}; do
        echo "${baseline}" | jq "${key} = ${value}"
    done
}

baseline="$(
    echo '{}' |
        jq '.obj.generator = "random"'
)"

# concurrent="$(seq 1 32)"
# size='4096 8192 16384 32768 65536 131072 262144 524288 1048576 2097152 4194304 8388608 16777216'

concurrent='20'
duration='60'
epochs='100'
size='4096 16384 65536 262144 1048576 4194304 16777216'
store='"minio" "cdl"'

declare -g documents=()
# documents+=($(
#     echo $baseline |
#     pipe '.kind' '"stat"' |
#     pipe '.concurrent' "${concurrent}" |
#     pipe '.duration' "${duration}" |
#     pipe '.obj.count' "10000" |
#     pipe '.storage' "${store}" |
#     jq -c
# ))
documents+=($(
    echo $baseline |
    pipe '.kind' '"get" "put"' |
    pipe '.concurrent' "${concurrent}" |
    pipe '.duration' "${duration}" |
    pipe '.obj.count' "2500" |
    pipe '.obj.size' "${size}" |
    pipe '.storage' "${store}" |
    jq -c
))

# Stop old servers
reset_object_store

# Estimate the total time
total="${#documents[@]}"
elapsed="$(( epochs * total * ( duration + ( 3 * SLEEP_SEC ) + SLEEP_OVERHEAD ) ))"
echo "* Estimated total time: ${elapsed}s"

# Execute
for epoch in $(seq 0 "$(( $epochs - 1 ))"); do
    # Create an output directory
    timestamp="$(date --utc --rfc-3339=seconds | sed 's/ /-/')"
    base_dir="./benchmark/s3/${timestamp}"
    mkdir -p "${base_dir}"

    for index in $(seq 0 "$(( $total - 1 ))"); do
        doc="${documents[index]}"
        echo -n "* Step: $(( epoch * total + index ))/$(( epochs * total )) "
        echo "${doc}" | jq | benchmark
    done
done
