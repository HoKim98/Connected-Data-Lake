#!/bin/sh
set -eu

# Reproduction step 3: run one registered condition. Runs inside the
# condition's client pod after 20-verify-frozen-config.sh has passed.
# TIER is one of: fabric (idle 100 Gbit/s), loaded (saturated line rate),
# 1g, 250m (constrained shares).

if [ "$#" -ne 5 ]; then
    echo 'usage: 30-run-condition.sh TIER CAMPAIGN_ROOT ROUND_ID STORAGE_IP METADATA_URI' >&2
    exit 64
fi
tier=$1; root=$2; round_id=$3; storage_ip=$4; metadata_uri=$5

case "$tier" in
    1g|250m|fabric|loaded) ;;
    *) echo 'tier must be 1g, 250m, fabric, or loaded' >&2; exit 64 ;;
esac
case "$tier" in
    loaded) max_records=12 ;;
    *)      max_records=15 ;;
esac

# Registered shaping preconditions: bidirectional token buckets on the
# client interface and the intermediate functional block device.
case "$tier" in
    1g)   rate_token='rate 1Gbit' ;;
    250m) rate_token='rate 250Mbit' ;;
    *)    rate_token='' ;;
esac
if [ -n "$rate_token" ]; then
    tc qdisc show dev eth0 | grep -q "tbf .* $rate_token"
    tc qdisc show dev ifb0 | grep -q "tbf .* $rate_token"
else
    ! tc qdisc show dev eth0 | grep -q tbf
fi

evidence="$root/evidence/final"
sh "$(dirname "$0")/20-verify-frozen-config.sh" "$evidence/FROZEN-CONFIG.json" "$storage_ip"

exec /opt/lakehouse/evidence-runner run \
    --run-sheet "$root/RUN-SHEET.csv" \
    --config "$evidence/FROZEN-CONFIG.json" \
    --round-evidence "$evidence/rounds/$round_id.json" \
    --evidence-dir "$evidence" \
    --client /opt/lakehouse/datafusion-client \
    --client-arg=--metadata \
    --client-arg="$metadata_uri" \
    --client-arg=--expected-plan \
    --client-arg="$evidence/frozen/expected-plan.txt" \
    --client-arg=--endpoint \
    --client-arg="http://$storage_ip:7070" \
    --client-arg=--offload-endpoint \
    --client-arg="http://$storage_ip:9000" \
    --client-arg=--peer-probe-endpoint \
    --client-arg="$storage_ip:7072" \
    --client-arg=--storage-uri-prefix \
    --client-arg=s3a://lakehouse/ \
    --client-arg=--storage-path-prefix \
    --client-arg=/data/lakehouse \
    --client-arg=--interface \
    --client-arg=eth0 \
    --client-arg=--sync-dir \
    --client-arg=/sync/table \
    --max-records "$max_records"
