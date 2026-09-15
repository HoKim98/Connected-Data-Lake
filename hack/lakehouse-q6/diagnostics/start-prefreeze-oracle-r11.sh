#!/bin/sh
set -eu

# r11 shaped-tier pre-freeze oracle launcher. Runs inside the tier's client
# pod. Mirrors start-prefreeze-oracle-r10-v1.sh with the tier parameterized
# and a registered bounded rate probe preceding the oracle.

if [ "$#" -ne 5 ]; then
    echo 'usage: start-prefreeze-oracle-r11.sh TIER RECORD_ID CLIENT_IP STORAGE_IP METADATA_URI' >&2
    exit 64
fi

tier=$1
record_id=$2
client_ip=$3
storage_ip=$4
metadata_uri=$5

case "$tier" in
    1g|250m|100m|native|fabric|loaded) ;;
    *) echo 'tier must be 1g, 250m, 100m, native, fabric, or loaded' >&2; exit 64 ;;
esac
case "$record_id" in
    prefreeze-oracle-r11-"$tier"-[a-z0-9][a-z0-9][a-z0-9]) ;;
    *) echo 'record id is outside the registered r11 tier oracle prefix' >&2; exit 64 ;;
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
    *) echo 'metadata URI is outside the registered Iceberg table' >&2; exit 64 ;;
esac

campaign_root=/tmp/lakehouse-r11-$tier
case "$tier" in
    fabric|loaded) storage_pod_name=lakehouse-runtime-a100-r11v2 ;;
    *) storage_pod_name=lakehouse-runtime-a100-r10 ;;
esac
run_sheet="$campaign_root/RUN-SHEET.csv"
evidence="$campaign_root/evidence/final"
frozen="$evidence/frozen"
oracle_root="$campaign_root/oracle/$record_id"
output="$frozen/$record_id.json"

test "${NODE_NAME:-}" = "${Q6_CLIENT_NODE:?set Q6_CLIENT_NODE in .env}"
test "$(printenv HOSTNAME)" = "lakehouse-client-cp-r11-$tier"
test -n "${POD_UID:-}"
test -f "$run_sheet"
case "$tier" in
    native) test "$(wc -l < "$run_sheet" | tr -d '[:space:]')" = 4 ;;
    loaded) test "$(wc -l < "$run_sheet" | tr -d '[:space:]')" = 13 ;;
    *) test "$(wc -l < "$run_sheet" | tr -d '[:space:]')" = 16 ;;
esac
test -d "$frozen"

# Registered shaping preconditions: both directions carry the tier's token
# bucket before any oracle byte moves.
case "$tier" in
    1g) rate_token='rate 1Gbit'; low=87500000; high=131250000 ;;
    250m) rate_token='rate 250Mbit'; low=21875000; high=32812500 ;;
    100m) rate_token='rate 100Mbit'; low=8750000; high=13125000 ;;
    native|fabric|loaded) rate_token=''; low=1; high=13125000000 ;;
esac
if [ -n "$rate_token" ]; then
    tc qdisc show dev eth0 | grep -q "tbf .* $rate_token"
    tc qdisc show dev ifb0 | grep -q "tbf .* $rate_token"
else
    ! tc qdisc show dev eth0 | grep -q tbf
fi

# Single-use oracle gate.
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

# Registered bounded rate probe: one signed 100-MiB ranged read through the
# shaped path; the achieved byte rate must fall inside [0.7R, 1.05R].
probe_url="http://$storage_ip:7070/lakehouse/data/lineitem/lineitem.1.parquet"
probe_bytes=104857600
probe_speed=$(curl -sS -o /dev/null \
    --aws-sigv4 aws:amz:us-east-1:s3 \
    -u "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
    -r 0-$((probe_bytes - 1)) \
    -w '%{speed_download}' \
    "$probe_url")
probe_int=${probe_speed%%.*}
{
    printf 'tier=%s\n' "$tier"
    printf 'probe_url=%s\n' "$probe_url"
    printf 'probe_bytes=%s\n' "$probe_bytes"
    printf 'achieved_bytes_per_second=%s\n' "$probe_speed"
    printf 'admitted_low=%s\nadmitted_high=%s\n' "$low" "$high"
    printf 'probed_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$frozen/rate-probe.txt"
test "$probe_int" -ge "$low"
test "$probe_int" -le "$high"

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
    "client_pod=lakehouse-client-cp-r11-$tier" \
    "storage_pod=$storage_pod_name" \
    "tier=$tier" \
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
