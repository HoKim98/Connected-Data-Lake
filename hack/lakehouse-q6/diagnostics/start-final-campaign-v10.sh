#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo 'usage: start-final-campaign-v10.sh CAMPAIGN_ROOT ROUND_ID' >&2
    exit 64
fi

root=$1
round_id=$2
test "$root" = /tmp/lakehouse-r09-v10lineage
test "$round_id" = round-42

run_sheet="$root/RUN-SHEET.csv"
evidence="$root/evidence/final"
config="$evidence/FROZEN-CONFIG.json"
round_evidence="$evidence/rounds/$round_id.json"
client=/opt/lakehouse/datafusion-client
log="$root/measurement-$round_id.log"
pid_file="$root/measurement-$round_id.pid"
metadata="${Q6_METADATA_URI:?set Q6_METADATA_URI in .env}"

for path in "$run_sheet" "$config" "$round_evidence" "$client" \
    "$evidence/frozen/expected-plan.txt"; do
    test -f "$path"
done
test ! -e "$log"
test ! -e "$pid_file"

nohup /opt/lakehouse/evidence-runner run \
    --run-sheet "$run_sheet" \
    --config "$config" \
    --round-evidence "$round_evidence" \
    --evidence-dir "$evidence" \
    --client "$client" \
    --client-arg=--metadata \
    --client-arg="$metadata" \
    --client-arg=--expected-plan \
    --client-arg="$evidence/frozen/expected-plan.txt" \
    --client-arg=--endpoint \
    --client-arg=http://${Q6_ENDPOINT_15:?set Q6_ENDPOINT_15 in .env}:7070 \
    --client-arg=--offload-endpoint \
    --client-arg=http://${Q6_ENDPOINT_15:?set Q6_ENDPOINT_15 in .env}:9000 \
    --client-arg=--peer-probe-endpoint \
    --client-arg=${Q6_ENDPOINT_15:?set Q6_ENDPOINT_15 in .env}:7072 \
    --client-arg=--storage-uri-prefix \
    --client-arg=s3a://lakehouse/ \
    --client-arg=--storage-path-prefix \
    --client-arg=/data/lakehouse \
    --client-arg=--interface \
    --client-arg=eth0 \
    --max-records 30 \
    > "$log" \
    2>&1 \
    < /dev/null &
pid=$!
printf '%s\n' "$pid" > "$pid_file"
sleep 1
kill -0 "$pid"
printf 'measurement_pid=%s\n' "$pid"
