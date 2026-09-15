#!/bin/sh
set -eu

# r11 loaded-fabric contention cell: host-level pain sampler on the A100
# storage host. Samples, every 2 seconds until the stop file appears:
#   - master NIC transmit/receive bytes per second (fabric pain)
#   - storage-v2 pod processor usage from its cgroup (gateway + wasm pain)
#   - block-device throughput from /proc/diskstats deltas (storage pain)
#
# usage: pain-sampler-r11-a100.sh POD_UID LOG_FILE

if [ "$#" -ne 2 ]; then
    echo 'usage: pain-sampler-r11-a100.sh POD_UID LOG_FILE' >&2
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

disk_sectors_read() {
    awk '$3 ~ /^(sd[a-z]+|nvme[0-9]+n[0-9]+)$/ {sum += $6} END {print sum}' /proc/diskstats
}

printf 'pain_sampler_started_utc=%s pod_cgroup=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$pod_cgroup" > "$log_file"
prev_rx=$(cat /sys/class/net/master/statistics/rx_bytes)
prev_tx=$(cat /sys/class/net/master/statistics/tx_bytes)
prev_cpu=$(read_cpu_usec)
prev_sect=$(disk_sectors_read)
stop_file="${log_file}.STOP"
rm -f "$stop_file"
while [ ! -e "$stop_file" ]; do
    sleep 2
    rx=$(cat /sys/class/net/master/statistics/rx_bytes)
    tx=$(cat /sys/class/net/master/statistics/tx_bytes)
    cpu=$(read_cpu_usec)
    sect=$(disk_sectors_read)
    printf 'utc=%s tx_bps=%s rx_bps=%s pod_cpu_cores_x1000=%s disk_read_bps=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        $(( (tx - prev_tx) / 2 )) \
        $(( (rx - prev_rx) / 2 )) \
        $(( (cpu - prev_cpu) / 2000 )) \
        $(( (sect - prev_sect) * 512 / 2 )) \
        >> "$log_file"
    prev_rx=$rx; prev_tx=$tx; prev_cpu=$cpu; prev_sect=$sect
done
printf 'pain_sampler_stopped_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log_file"
