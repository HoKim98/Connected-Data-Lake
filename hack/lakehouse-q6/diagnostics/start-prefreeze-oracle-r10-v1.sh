#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
    echo 'usage: start-prefreeze-oracle-r10-v1.sh RECORD_ID CLIENT_IP STORAGE_IP METADATA_URI' >&2
    exit 64
fi

record_id=$1
client_ip=$2
storage_ip=$3
metadata_uri=$4

case "$record_id" in
    prefreeze-oracle-r10-v1-[a-z0-9][a-z0-9][a-z0-9]) ;;
    *) echo 'record id is outside the registered r10 version-one oracle prefix' >&2; exit 64 ;;
esac
case "$client_ip" in
    *[!0-9.]*|'') echo 'client IP must be a literal IPv4 address' >&2; exit 64 ;;
esac
case "$storage_ip" in
    *[!0-9.]*|'') echo 'storage IP must be a literal IPv4 address' >&2; exit 64 ;;
esac
test "$client_ip" != "$storage_ip"
case "$metadata_uri" in
    s3a://lakehouse/warehouse/tpch/lineitem/metadata/*.metadata.json) ;;
    *) echo 'metadata URI is outside the registered r10 Iceberg table' >&2; exit 64 ;;
esac

campaign_root=/tmp/lakehouse-r10-v1lineage
run_sheet="$campaign_root/RUN-SHEET.csv"
evidence="$campaign_root/evidence/final"
frozen="$evidence/frozen"
oracle_root="$campaign_root/oracle/$record_id"
output="$frozen/$record_id.json"
expected_run_sheet_sha256=d25c8c8676c8416c8fa167b45bc25b682414c8d5f335ec054a0d4a542e8a4429

test "${NODE_NAME:-}" = "${Q6_CLIENT_NODE:?set Q6_CLIENT_NODE in .env}"
test "$(printenv HOSTNAME)" = lakehouse-client-control-plane-r10
test -n "${POD_UID:-}"
test -f "$run_sheet"
test "$(sha256sum "$run_sheet" | awk '{print $1}')" = "$expected_run_sheet_sha256"
test "$(wc -l < "$run_sheet" | tr -d '[:space:]')" = 13
test -d "$frozen"

# The registered opening oracle is a single-use identity. Any prior oracle,
# partial output, measurement prefix, or launcher directory consumes this
# lineage instead of authorizing a replacement.
test -z "$(find "$frozen" -maxdepth 1 -type f -name 'prefreeze-oracle-*.json' -print -quit)"
for directory in warmup raw flow rounds; do
    if [ -d "$evidence/$directory" ]; then
        test -z "$(find "$evidence/$directory" -type f -print -quit)"
    fi
done
test ! -e "$oracle_root"
test ! -e "$output"
test ! -e "$output.partial"

umask 077
mkdir -p "$campaign_root/oracle"
mkdir "$oracle_root"

nohup /opt/lakehouse/datafusion-client \
    --oracle \
    --oracle-client-ip "$client_ip" \
    --record-id "$record_id" \
    --experiment practical \
    --cycle 10 \
    --position 1 \
    --path C-wasm-edma \
    --metadata "$metadata_uri" \
    --endpoint "http://$storage_ip:7070" \
    --offload-endpoint "http://$storage_ip:9000" \
    --peer-probe-endpoint "$storage_ip:7072" \
    --storage-uri-prefix s3a://lakehouse/ \
    --storage-path-prefix /data/lakehouse \
    --interface eth0 \
    --output "$output" \
    --partitions 16 \
    > "$oracle_root/oracle.stdout" \
    2> "$oracle_root/oracle.stderr" \
    < /dev/null &
pid=$!
printf '%s\n' "$pid" > "$oracle_root/pid"
printf '%s\n' \
    'campaign=lakehouse-q6-edma-02' \
    'namespace=lakehouse-q6-20260725-r10' \
    'client_pod=lakehouse-client-control-plane-r10' \
    'storage_pod=lakehouse-runtime-a100-r10' \
    "record_id=$record_id" \
    "client_ip=$client_ip" \
    "storage_ip=$storage_ip" \
    "metadata_uri=$metadata_uri" \
    'offload_depth=8' \
    "output=$output" \
    > "$oracle_root/invocation.txt"
printf 'launched_utc=%s\nlaunched_uptime=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(cut -d' ' -f1 /proc/uptime)" \
    >> "$oracle_root/invocation.txt"
sleep 1
kill -0 "$pid"
printf 'oracle_pid=%s\n' "$pid"
