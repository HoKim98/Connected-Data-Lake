#!/bin/sh
set -eu

# Reproduction step 2: verify a condition's frozen configuration before any
# measurement. The configuration must have been published before the first
# warm-up and must carry the registered constants.

if [ "$#" -ne 2 ]; then
    echo 'usage: 20-verify-frozen-config.sh CONFIG_JSON STORAGE_IP' >&2
    exit 64
fi
config=$1
storage_ip=$2

jq -e --arg storage_ip "$storage_ip" '
    .schema_version == "lakehouse.evidence-config.v1" and
    .complete == true and .admitted == true and
    (.admission_failures | length) == 0 and
    .frozen_before_first_warmup == true and
    .expected_canonical_scaled_integer == "123304268884637" and
    .network.storage_pod_ip == $storage_ip and
    .network.s3_endpoint == ("http://" + $storage_ip + ":7070") and
    .network.result_return_endpoint == ("http://" + $storage_ip + ":9000") and
    .network.counter_interface == "eth0" and
    .network.service_used == false and
    .network.snat_observed == false and
    .network.dnat_observed == false and
    .engine.datafusion_partitions == 16
  ' "$config" >/dev/null
echo "frozen configuration verified: $config"
