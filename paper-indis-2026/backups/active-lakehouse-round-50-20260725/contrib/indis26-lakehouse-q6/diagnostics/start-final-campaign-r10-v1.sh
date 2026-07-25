#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
    echo 'usage: start-final-campaign-r10-v1.sh CAMPAIGN_ROOT ROUND_ID STORAGE_IP METADATA_URI' >&2
    exit 64
fi

root=$1
round_id=$2
storage_ip=$3
metadata_uri=$4

test "$root" = /tmp/indis26-r10-v1lineage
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
    *) echo 'metadata URI is outside the registered r10 Iceberg table' >&2; exit 64 ;;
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
expected_run_sheet_sha256=d25c8c8676c8416c8fa167b45bc25b682414c8d5f335ec054a0d4a542e8a4429

test "${NODE_NAME:-}" = 00000000-0000-0000-0000-ac1f6bc7c432
test "$(printenv HOSTNAME)" = lakehouse-client-control-plane-r10
test -n "${POD_UID:-}"
for path in "$run_sheet" "$config" "$round_evidence" "$client" \
    "$runner" "$expected_plan" "$resource_freeze" \
    "$evidence/frozen/environment.txt" "$evidence/frozen/route.txt" \
    "$evidence/frozen/opening-gate.json"; do
    test -f "$path"
done
test "$(sha256sum "$run_sheet" | awk '{print $1}')" = "$expected_run_sheet_sha256"
test "$(wc -l < "$run_sheet" | tr -d '[:space:]')" = 13

# Bind this launcher to the exact r10 resources and direct endpoints already
# admitted by the immutable configuration. The evidence runner performs the
# complete typed validation again before it can create a warm-up.
jq -e \
    --arg storage_ip "$storage_ip" \
    '
      .schema_version == "indis26.evidence-config.v1" and
      .complete == true and .admitted == true and
      (.admission_failures | length) == 0 and
      .frozen_before_first_warmup == true and
      .expected_canonical_scaled_integer == "123304268884637" and
      .placement.client_node == "00000000-0000-0000-0000-ac1f6bc7c432" and
      .placement.storage_node == "2faafb35-ff5c-03d8-1000-cb99fc9dfac0" and
      .placement.client_pod_name == "lakehouse-client-control-plane-r10" and
      .placement.storage_pod_name == "lakehouse-runtime-a100-r10" and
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

# Measurement always begins from the registered zero-record prefix. A prior
# launcher, runner lock, partial row, or prior opening-oracle identity rejects
# this lineage; the script never resumes or replaces it.
test ! -e "$log"
test ! -e "$pid_file"
test ! -e "$evidence/.runner.lock"
for directory in warmup raw flow; do
    if [ -d "$evidence/$directory" ]; then
        test -z "$(find "$evidence/$directory" -type f -print -quit)"
    fi
done
oracle_count=$(find "$evidence/frozen" -maxdepth 1 -type f \
    -name 'prefreeze-oracle-r10-v1-???.json' -print | wc -l | tr -d '[:space:]')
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
    --max-records 12 \
    > "$log" \
    2>&1 \
    < /dev/null &
pid=$!
printf '%s\n' "$pid" > "$pid_file"
sleep 1
kill -0 "$pid"
printf 'measurement_pid=%s\n' "$pid"
