#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

###########################################################
#   Collect                                               #
###########################################################

# Headers
echo -n "kind,type,duration_seconds,concurrency,obj_size"
echo -n ",dur_median_millis,fastest_millis,slowest_millis,std_dev_millis"
echo -n ",dur_99_millis,dur_90_millis,dur_avg_millis,requests"
echo -n ",avg_cpu,avg_cpu_usr,avg_cpu_system,avg_mem"
echo -n ",ttfb_average_millis,ttfb_fastest_millis,ttfb_p25_millis,ttfb_median_millis"
echo -n ",ttfb_p75_millis,ttfb_p90_millis,ttfb_p99_millis,ttfb_slowest_millis,ttfb_std_dev_millis"
echo

for file in $(find ./benchmark -name '*.json'); do
    kind="$(basename "${file}" | grep -Po '^[a-z]+')"
    type="$(cat "${file}" | jq -r '.operations | last | .type')"
    duration_seconds="$(basename "${file}" | grep -Po '\-d\K[0-9]+')"
    concurrency="$(cat "${file}" | jq -r '.operations | last | .concurrency')"
    obj_size="$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.obj_size')"
    echo -n "${kind},${type},${duration_seconds},${concurrency},${obj_size}"

    echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.dur_median_millis')"
    echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.fastest_millis')"
    echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.slowest_millis')"
    echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.std_dev_millis')"
    echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.dur_99_millis')"
    echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.dur_90_millis')"
    echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.dur_avg_millis')"
    echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.requests')"

    # storage process stat
    stat_file="./benchmark/storage-stat/$(basename "${file}" | sed 's/\.json/\.log/')"
    if [ -f "${stat_file}" ]; then
        echo -n ",$(
            cat "${stat_file}" |
                grep -P "^[0-9:]+ +[AP]M +${UID} +[0-9]+ +([0-9\.]+ +){6} [a-z-]+$" |
                awk '{print $9}' |
                ./hack/avg.py
        )"
        echo -n ",$(
            cat "${stat_file}" |
                grep -P "^[0-9:]+ +[AP]M +${UID} +[0-9]+ +([0-9\.]+ +){6} [a-z-]+$" |
                awk '{print $5}' |
                ./hack/avg.py
        )"
        echo -n ",$(
            cat "${stat_file}" |
                grep -P "^[0-9:]+ +[AP]M +${UID} +[0-9]+ +([0-9\.]+ +){6} [a-z-]+$" |
                awk '{print $6}' |
                ./hack/avg.py
        )"
        echo -n ",$(
            cat "${stat_file}" |
                grep -P "^[0-9:]+ +[AP]M +${UID} +[0-9]+ +([0-9\.]+ +){5} [a-z-]+$" |
                awk '{print $8}' |
                ./hack/avg.py
        )"
    else
        echo -n ',,,,'
    fi

    # TTFB (Time-To-First-Byte)
    if [ "x${type}" == 'xGET' ]; then
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.average_millis')"
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.fastest_millis')"
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.p25_millis')"
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.median_millis')"
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.p75_millis')"
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.p90_millis')"
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.p99_millis')"
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.slowest_millis')"
        echo -n ",$(cat "${file}" | jq -r '.operations | last | .single_sized_requests.first_byte.std_dev_millis')"
    fi

    # Next line
    echo
done
