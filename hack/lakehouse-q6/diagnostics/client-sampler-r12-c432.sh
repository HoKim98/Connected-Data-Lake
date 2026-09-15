#!/bin/sh
set -eu

# r12 core scenario: client-host utilization sampler on the analytical
# client's node. Samples, every 2 seconds until the stop file appears:
#   - the analytical client pod's processor usage from its cgroup
#   - whole-host processor busy fraction from /proc/stat deltas
#
# usage: client-sampler-r12-c432.sh POD_UID LOG_FILE

if [ "$#" -ne 2 ]; then
    echo 'usage: client-sampler-r12-c432.sh POD_UID LOG_FILE' >&2
    exit 64
fi

pod_uid=$1
log_file=$2

uid_token=$(printf '%s' "$pod_uid" | tr '-' '_')
pod_cgroup=$(find /sys/fs/cgroup/kubepods.slice -maxdepth 2 -type d \
    -name "*${uid_token}*" | head -1)
test -n "$pod_cgroup"
test -f "$pod_cgroup/cpu.stat"

read_cpu_usec() {
    awk '$1 == "usage_usec" {print $2}' "$pod_cgroup/cpu.stat"
}

read_host_busy_and_total() {
    awk '/^cpu / {
        idle = $5 + $6
        total = 0
        for (i = 2; i <= NF; i++) total += $i
        print total - idle, total
    }' /proc/stat
}

printf 'client_sampler_started_utc=%s pod_cgroup=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$pod_cgroup" > "$log_file"
prev_cpu=$(read_cpu_usec)
set -- $(read_host_busy_and_total)
prev_busy=$1
prev_total=$2
stop_file="${log_file}.STOP"
rm -f "$stop_file"
while [ ! -e "$stop_file" ]; do
    sleep 2
    cpu=$(read_cpu_usec)
    set -- $(read_host_busy_and_total)
    busy=$1
    total=$2
    printf 'utc=%s pod_cpu_cores_x1000=%s host_busy_permille=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        $(( (cpu - prev_cpu) / 2000 )) \
        $(( (busy - prev_busy) * 1000 / (total - prev_total) )) \
        >> "$log_file"
    prev_cpu=$cpu
    prev_busy=$busy
    prev_total=$total
done
printf 'client_sampler_stopped_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log_file"
