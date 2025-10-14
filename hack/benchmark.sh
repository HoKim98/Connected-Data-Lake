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
BENCHMARK_TIMESTAMP="$(date --utc --rfc-3339=seconds | sed 's/ /-/')"
INFLUXDB3_PORT="8181"

# Create an output directory
base_dir="./benchmark/${BENCHMARK_TIMESTAMP}"
mkdir -p "${base_dir}"

###########################################################
#   Cleanup                                               #
###########################################################

function create_bucket() {
    # Parse arguments
    declare -g args=(
        's3cmd' 'mb' "s3://${BENCHMARK_BUCKET}"
        '--no-ssl'
        '--host' "127.0.0.1:${BENCHMARK_PORT}"
        '--host-bucket' "127.0.0.1:${BENCHMARK_PORT}"
        '--access_key' "${AWS_ACCESS_KEY_ID}"
        '--secret_key' "${AWS_SECRET_ACCESS_KEY}"
        '--region' "${AWS_REGION}"
        '--force'
        '--quiet'
        '--recursive'
    )

    # Execute
    cmd="${args[@]}"
    echo "\$ ${cmd}"
    ${cmd} || true
}

function cleanup_bucket() {
    # Parse arguments
    declare -g args=(
        's3cmd' 'rb' "s3://${BENCHMARK_BUCKET}"
        '--no-ssl'
        '--host' "127.0.0.1:${BENCHMARK_PORT}"
        '--host-bucket' "127.0.0.1:${BENCHMARK_PORT}"
        '--access_key' "${AWS_ACCESS_KEY_ID}"
        '--secret_key' "${AWS_SECRET_ACCESS_KEY}"
        '--region' "${AWS_REGION}"
        '--force'
        '--quiet'
        '--recursive'
    )

    # Execute
    while :; do
        cmd="${args[@]}"
        echo "\$ ${cmd}"
        ${cmd} && break
        sleep 1
    done
}

trap 'cleanup_bucket' KILL QUIT

###########################################################
#   Do benchmark                                          #
###########################################################

function benchmark() {
    doc="$(cat <&0)"
    echo "${doc}" | jq

    # Cleanup the bucket
    cleanup_bucket

    # Parse primary arguments
    kind="$(echo "${doc}" | jq -r '.kind')"
    concurrent="$(echo "${doc}" | jq -r '.concurrent')"
    duration="$(echo "${doc}" | jq -r '.duration')"
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'put' ]; then
        size="$(echo "${doc}" | jq -r '.obj.size')"
    fi

    # Parse filename
    filename="${base_dir}/${BENCHMARK_STORAGE}-${kind}-d${duration}-c${concurrent}"
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'put' ]; then
        filename="${filename}-s${size}"
    fi
    filename="${filename}.json"

    # Parse InfluxDB URL
    # influxdb="http://${INFLUXDB3_AUTH_TOKEN}@${BENCHMARK_IP}:${INFLUXDB3_PORT}/${INFLUXDB3_BUCKET}/benchmark?storage=${BENCHMARK_STORAGE}"

    # Parse arguments
    declare -g args=(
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
        args+=('--objects' "$(echo "${doc}" | jq -r '.obj.count')")
    fi
    if [ "${kind}" == 'get' ] || [ "${kind}" == 'put' ]; then
        args+=('--obj.size' "${size}")
    fi

    # Execute
    cmd="${BENCHMARK_PREFIX} warp ${args[@]}"
    echo "\$ ${cmd}"
    ${cmd} >"${filename}"
}

function pipe() {
    key="$1"
    values="$2"
    baseline="$(cat)"

    for value in ${values}; do
        echo "${baseline}" | jq "${key} = ${value}"
    done
}

baseline="$(
    echo '{}' |
        jq '.storage = "'"${BENCHMARK_STORAGE}"'"' |
        jq '.duration = 300' |
        jq '.obj.generator = "random"'
)"

# concurrent="$(seq 1 32)"
# size='4096 8192 16384 32768 65536 131072 262144 524288 1048576 2097152 4194304 8388608 16777216'

concurrent='4 8 12 16 20 24 28 32'
size='4096 16384 65536 262144 1048576 4194304 16777216'

declare -g documents=($(
    echo $baseline |
    pipe '.kind' '"stat"' |
    pipe '.concurrent' "${concurrent}" |
    pipe '.obj.count' "10000" |
    jq -c
))
documents+=($(
    echo $baseline |
    pipe '.kind' '"get" "put"' |
    pipe '.concurrent' "${concurrent}" |
    pipe '.obj.count' "2500" |
    pipe '.obj.size' "${size}" |
    jq -c
))

# Init
create_bucket

# Execute
total="${#documents[@]}"
for index in $(seq 0 "$(( $total - 1 ))"); do
    doc="${documents[index]}"
    echo -n "* Step: ${index}/${total} "
    echo "${doc}" | jq | benchmark
done

# Cleanup
cleanup_bucket
