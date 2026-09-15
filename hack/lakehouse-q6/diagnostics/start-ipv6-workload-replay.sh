#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
    echo 'usage: start-ipv6-workload-replay.sh RECORD_ID CLIENT_IP STORAGE_IP METADATA_URI' >&2
    exit 64
fi

record_id=$1
client_ip=$2
storage_ip=$3
metadata_uri=$4

case "$record_id" in
    r37-v6diag-oracle-[0-9][0-9]) ;;
    *) echo 'record id is outside the registered Round 37 diagnostic prefix' >&2; exit 64 ;;
esac
case "$client_ip" in
    *[!0-9.]*|'') echo 'client IP must be a literal IPv4 address' >&2; exit 64 ;;
esac
case "$storage_ip" in
    *[!0-9.]*|'') echo 'storage IP must be a literal IPv4 address' >&2; exit 64 ;;
esac
case "$metadata_uri" in
    s3a://lakehouse/warehouse/tpch/lineitem/metadata/*.metadata.json) ;;
    *) echo 'metadata URI is outside the registered Iceberg table' >&2; exit 64 ;;
esac

root="/tmp/$record_id"
umask 077
mkdir "$root"

nohup /opt/lakehouse/datafusion-client \
    --oracle \
    --oracle-client-ip "$client_ip" \
    --record-id "$record_id" \
    --experiment practical \
    --cycle 37 \
    --position 1 \
    --path C-wasm-batch \
    --metadata "$metadata_uri" \
    --endpoint "http://$storage_ip:7070" \
    --offload-endpoint "http://$storage_ip:9000" \
    --peer-probe-endpoint "$storage_ip:7072" \
    --storage-uri-prefix s3a://lakehouse/ \
    --storage-path-prefix /data/lakehouse \
    --interface eth0 \
    --output "$root/oracle.json" \
    --partitions 16 \
    > "$root/oracle.stdout" \
    2> "$root/oracle.stderr" \
    < /dev/null &
pid=$!
printf '%s\n' "$pid" > "$root/pid"
printf 'record_id=%s\nclient_ip=%s\nstorage_ip=%s\nmetadata_uri=%s\n' \
    "$record_id" "$client_ip" "$storage_ip" "$metadata_uri" \
    > "$root/invocation.txt"
printf 'launched_utc=%s\nlaunched_uptime=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(cut -d' ' -f1 /proc/uptime)" \
    >> "$root/invocation.txt"
sleep 1
kill -0 "$pid"
printf 'oracle_pid=%s\n' "$pid"
