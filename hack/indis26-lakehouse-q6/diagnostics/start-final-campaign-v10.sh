#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo 'usage: start-final-campaign-v10.sh CAMPAIGN_ROOT ROUND_ID' >&2
    exit 64
fi

root=$1
round_id=$2
test "$root" = /tmp/indis26-r09-v10lineage
test "$round_id" = round-42

run_sheet="$root/RUN-SHEET.csv"
evidence="$root/evidence/final"
config="$evidence/FROZEN-CONFIG.json"
round_evidence="$evidence/rounds/$round_id.json"
client=/opt/indis26/datafusion-client
log="$root/measurement-$round_id.log"
pid_file="$root/measurement-$round_id.pid"
metadata=s3a://indis26/warehouse/tpch/lineitem/metadata/00001-f2a4b576-c53f-47bb-b4a0-ae48e147deb9.metadata.json

for path in "$run_sheet" "$config" "$round_evidence" "$client" \
    "$evidence/frozen/expected-plan.txt"; do
    test -f "$path"
done
test ! -e "$log"
test ! -e "$pid_file"

nohup /opt/indis26/evidence-runner run \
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
    --client-arg=http://10.48.87.40:7070 \
    --client-arg=--offload-endpoint \
    --client-arg=http://10.48.87.40:9000 \
    --client-arg=--peer-probe-endpoint \
    --client-arg=10.48.87.40:7072 \
    --client-arg=--storage-uri-prefix \
    --client-arg=s3a://indis26/ \
    --client-arg=--storage-path-prefix \
    --client-arg=/data/indis26 \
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
