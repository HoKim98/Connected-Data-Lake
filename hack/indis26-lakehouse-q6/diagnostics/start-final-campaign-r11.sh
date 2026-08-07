#!/bin/sh
set -eu

# r11 shaped-tier measurement launcher. Runs inside the tier's client pod.
# Mirrors start-final-campaign-r10-v1.sh with the tier parameterized, fifteen
# records, and the synchronize-then-query directory argument.

if [ "$#" -ne 5 ]; then
    echo 'usage: start-final-campaign-r11.sh TIER CAMPAIGN_ROOT ROUND_ID STORAGE_IP METADATA_URI' >&2
    exit 64
fi

tier=$1
root=$2
round_id=$3
storage_ip=$4
metadata_uri=$5

case "$tier" in
    1g|250m|100m|native|fabric|loaded) ;;
    *) echo 'tier must be 1g, 250m, 100m, native, fabric, or loaded' >&2; exit 64 ;;
esac
test "$root" = "/tmp/indis26-r11-$tier"
case "$round_id" in
    round-[0-9]*) ;;
    *) echo 'round id must have the canonical numeric round-N form' >&2; exit 64 ;;
esac
round_number=${round_id#round-}
case "$round_number" in
    *[!0-9]*|'') echo 'round id must have the canonical numeric round-N form' >&2; exit 64 ;;
esac
case "$storage_ip" in
    *[!0-9.]*|'') echo 'storage IP must be a literal IPv4 address' >&2; exit 64 ;;
esac
case "$metadata_uri" in
    s3a://indis26/warehouse/tpch/lineitem/metadata/*.metadata.json) ;;
    *) echo 'metadata URI is outside the registered Iceberg table' >&2; exit 64 ;;
esac

run_sheet="$root/RUN-SHEET.csv"
evidence="$root/evidence/final"
config="$evidence/FROZEN-CONFIG.json"
round_evidence="$evidence/rounds/$round_id.json"
expected_plan="$evidence/frozen/expected-plan.txt"
resource_freeze="$evidence/frozen/resource-isolation.txt"
client=/opt/indis26/datafusion-client
runner=/opt/indis26/evidence-runner
log="$root/measurement-$round_id.log"
pid_file="$root/measurement-$round_id.pid"

test "${NODE_NAME:-}" = 00000000-0000-0000-0000-ac1f6bc7c432
test "$(printenv HOSTNAME)" = "lakehouse-client-cp-r11-$tier"
test -n "${POD_UID:-}"
for path in "$run_sheet" "$config" "$round_evidence" "$client" \
    "$runner" "$expected_plan" "$resource_freeze" \
    "$evidence/frozen/environment.txt" "$evidence/frozen/route.txt" \
    "$evidence/frozen/opening-gate.json" \
    "$evidence/frozen/rate-probe.txt"; do
    test -f "$path"
done
case "$tier" in
    native) expected_rows=4; max_records=3 ;;
    loaded) expected_rows=13; max_records=12 ;;
    fabric) expected_rows=16; max_records=15 ;;
    *) expected_rows=16; max_records=15 ;;
esac
# The fabric cell targets the second storage pod (Amendment 9); shaped and
# native tiers keep the r10 storage pod as the constant server (Amendment 1).
case "$tier" in
    fabric|loaded) storage_pod_name=lakehouse-runtime-a100-r11v2 ;;
    *) storage_pod_name=lakehouse-runtime-a100-r10 ;;
esac
test "$(wc -l < "$run_sheet" | tr -d '[:space:]')" = "$expected_rows"

# Registered shaping preconditions repeated at measurement launch.
case "$tier" in
    1g) rate_token='rate 1Gbit' ;;
    250m) rate_token='rate 250Mbit' ;;
    100m) rate_token='rate 100Mbit' ;;
    native|fabric|loaded) rate_token='' ;;
esac
if [ -n "$rate_token" ]; then
    tc qdisc show dev eth0 | grep -q "tbf .* $rate_token"
    tc qdisc show dev ifb0 | grep -q "tbf .* $rate_token"
else
    ! tc qdisc show dev eth0 | grep -q tbf
fi

jq -e \
    --arg storage_ip "$storage_ip" \
    --arg client_pod "lakehouse-client-cp-r11-$tier" \
    --arg storage_pod "$storage_pod_name" \
    '
      .schema_version == "indis26.evidence-config.v1" and
      .complete == true and .admitted == true and
      (.admission_failures | length) == 0 and
      .frozen_before_first_warmup == true and
      .expected_canonical_scaled_integer == "123304268884637" and
      .placement.client_node == "00000000-0000-0000-0000-ac1f6bc7c432" and
      .placement.storage_node == "2faafb35-ff5c-03d8-1000-cb99fc9dfac0" and
      .placement.client_pod_name == $client_pod and
      .placement.storage_pod_name == $storage_pod and
      .network.storage_pod_ip == $storage_ip and
      .network.s3_endpoint == ("http://" + $storage_ip + ":7070") and
      .network.result_return_endpoint == ("http://" + $storage_ip + ":9000") and
      .network.counter_interface == "eth0" and
      .network.service_used == false and
      .network.snat_observed == false and
      .network.dnat_observed == false and
      .engine.datafusion_partitions == 16 and
      .round_policy.max_total_seconds == 3600 and
      .round_policy.stop_new_work_margin_seconds == 120
    ' "$config" >/dev/null
jq -e --arg round_id "$round_id" '
    .schema_version == "indis26.invocation-round.v1" and
    .complete == true and .admitted == true and
    (.admission_failures | length) == 0 and
    .round_id == $round_id and
    .ledger_opened_before_actions == true
  ' "$round_evidence" >/dev/null
test "$(sed -n 's/^namespace=//p' "$resource_freeze")" = indis26-lakehouse-q6-20260725-r10
test "$(sed -n 's/^persistent_volume_claim=//p' "$resource_freeze")" = iceberg-q6-sf100-r10
test "$(sed -n 's/^only_storage_pod_mounts_pvc=//p' "$resource_freeze")" = true
test "$(sed -n 's/^client_has_no_volume_mount=//p' "$resource_freeze")" = true

test ! -e "$log"
test ! -e "$pid_file"
for directory in warmup raw flow; do
    if [ -d "$evidence/$directory" ]; then
        test -z "$(find "$evidence/$directory" -type f -print -quit)"
    fi
done
oracle_count=$(find "$evidence/frozen" -maxdepth 1 -type f \
    -name "prefreeze-oracle-r11-$tier-???.json" -print | wc -l | tr -d '[:space:]')
test "$oracle_count" = 1

umask 077
nohup "$runner" run \
    --run-sheet "$run_sheet" \
    --config "$config" \
    --round-evidence "$round_evidence" \
    --evidence-dir "$evidence" \
    --client "$client" \
    --client-arg=--metadata \
    --client-arg="$metadata_uri" \
    --client-arg=--expected-plan \
    --client-arg="$expected_plan" \
    --client-arg=--endpoint \
    --client-arg="http://$storage_ip:7070" \
    --client-arg=--offload-endpoint \
    --client-arg="http://$storage_ip:9000" \
    --client-arg=--peer-probe-endpoint \
    --client-arg="$storage_ip:7072" \
    --client-arg=--storage-uri-prefix \
    --client-arg=s3a://indis26/ \
    --client-arg=--storage-path-prefix \
    --client-arg=/data/indis26 \
    --client-arg=--interface \
    --client-arg=eth0 \
    --client-arg=--sync-dir \
    --client-arg=/sync/table \
    --max-records "$max_records" \
    > "$log" \
    2>&1 \
    < /dev/null &
pid=$!
printf '%s\n' "$pid" > "$pid_file"
sleep 1
kill -0 "$pid"
printf 'measurement_pid=%s\n' "$pid"
