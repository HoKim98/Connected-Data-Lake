#!/bin/sh
set -eu

# r11 loaded-fabric contention cell: background bulk-load generator.
# Runs on the second control-plane host (never the measurement client host).
# Drives N parallel signed ranged reads against the storage-v2 gateway,
# optionally rate-capped per stream, until the stop file appears.
#
# usage: loadgen-r11-c404.sh STORAGE_IP STREAMS PER_STREAM_LIMIT LOG_DIR
#   PER_STREAM_LIMIT: curl --limit-rate value (e.g. 260M) or "none"

if [ "$#" -ne 4 ]; then
    echo 'usage: loadgen-r11-c404.sh STORAGE_IP STREAMS PER_STREAM_LIMIT LOG_DIR' >&2
    exit 64
fi

storage_ip=$1
streams=$2
limit=$3
log_dir=$4

test -n "${AWS_ACCESS_KEY_ID:-}"
test -n "${AWS_SECRET_ACCESS_KEY:-}"
mkdir -p "$log_dir"
stop_file="$log_dir/STOP"
rm -f "$stop_file"

# Spread streams across the table's parquet objects so the gateway serves
# distinct offsets; 100 MiB ranged reads repeated until stopped.
run_stream() {
    stream=$1
    file_index=$(( (stream % 44) + 1 ))
    url="http://$storage_ip:7070/lakehouse/data/lineitem/lineitem.$file_index.parquet"
    offset=$(( (stream * 97) % 400 ))
    start=$((offset * 1048576))
    end=$(( (offset + 100) * 1048576 - 1 ))
    while [ ! -e "$stop_file" ]; do
        if [ "$limit" = none ]; then
            curl -sS -o /dev/null \
                --aws-sigv4 aws:amz:us-east-1:s3 \
                -u "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
                -r "$start-$end" \
                -w "stream=$stream bytes=%{size_download} bps=%{speed_download} rc=%{response_code}\n" \
                "$url" >> "$log_dir/stream-$stream.log" 2>&1 || sleep 1
        else
            curl -sS -o /dev/null \
                --aws-sigv4 aws:amz:us-east-1:s3 \
                -u "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
                --limit-rate "$limit" \
                -r "$start-$end" \
                -w "stream=$stream bytes=%{size_download} bps=%{speed_download} rc=%{response_code}\n" \
                "$url" >> "$log_dir/stream-$stream.log" 2>&1 || sleep 1
        fi
    done
}

i=0
while [ "$i" -lt "$streams" ]; do
    run_stream "$i" &
    i=$((i + 1))
done

# Local aggregate receive-rate samples over the fabric interface.
prev=$(cat /sys/class/net/master/statistics/rx_bytes)
while [ ! -e "$stop_file" ]; do
    sleep 2
    now=$(cat /sys/class/net/master/statistics/rx_bytes)
    printf 'utc=%s rx_bps=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" $(( (now - prev) / 2 )) \
        >> "$log_dir/aggregate-rx.log"
    prev=$now
done
wait
printf 'load_stopped_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$log_dir/aggregate-rx.log"
