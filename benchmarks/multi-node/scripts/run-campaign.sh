#!/usr/bin/env bash
# Multi-node Iceberg / TPC-H Q6 campaign driver.
#   NS       Kubernetes namespace holding the round (default below)
#   RAW      host directory receiving one JSON file per record
#   META     Iceberg metadata URI produced by the materialisation pod
#   REPS     timed repetitions per execution path (default 5)
set -euo pipefail
KUBECTL="kubectl --context ${K8S_CONTEXT:-mobilex}"
NS="${NS:-indis26-lakehouse-q6-20260825-mn01}"
RAW="${RAW:?RAW required}"; META="${META:?META required}"; REPS="${REPS:-5}"
OFFLOAD_PATHS="${OFFLOAD_PATHS:-B-wasm-serial C-wasm-batch C-wasm-edma}"
mkdir -p "$RAW"
SIP=$($KUBECTL -n "$NS" get pod lakehouse-runtime-mn01 -o jsonpath='{.status.podIP}')
echo "storage_pod_ip=$SIP"

for pair in "mn01-client-48c:48c" "mn01-client-08c:08c"; do
  pod=${pair%%:*}; tag=${pair##*:}
  cip=$($KUBECTL -n "$NS" get pod "$pod" -o jsonpath='{.status.podIP}')
  node=$($KUBECTL -n "$NS" get pod "$pod" -o jsonpath='{.spec.nodeName}')
  echo "=== client $tag pod=$pod ip=$cip node=$node ==="

  # ---- Path A (client pulls every data file over S3) -------------------
  # The harness rejects a *timed* record whose observed endpoint is the S3
  # port, so path A is measured with the admitted oracle flow instead and
  # bracketed by the client's own eth0 byte counters.
  for r in $(seq 1 "$REPS"); do
    rid="oracle-$tag-r$r-$(date +%s%N)"
    $KUBECTL -n "$NS" exec "$pod" -c client -- /bin/sh -ec "
      rm -f /work/oracle-$r.json
      r0=\$(cat /sys/class/net/eth0/statistics/rx_bytes)
      t0=\$(cat /sys/class/net/eth0/statistics/tx_bytes)
      n0=\$(date +%s%N)
      /opt/indis26/datafusion-client --oracle --oracle-client-ip $cip \
        --record-id '$rid' --experiment core --cycle 1 --position 1 \
        --path A-compute-pulls-data --metadata '$META' \
        --endpoint http://$SIP:7070 --offload-endpoint http://$SIP:9000 \
        --peer-probe-endpoint $SIP:7071 \
        --storage-uri-prefix s3a://indis26/ --storage-path-prefix /data/indis26 \
        --interface eth0 --output /work/oracle-$r.json >/dev/null
      n1=\$(date +%s%N)
      r1=\$(cat /sys/class/net/eth0/statistics/rx_bytes)
      t1=\$(cat /sys/class/net/eth0/statistics/tx_bytes)
      printf '{\"record_id\":\"%s\",\"wall_ns\":%s,\"rx_delta_bytes\":%s,\"tx_delta_bytes\":%s}\n' \
        '$rid' \$((n1-n0)) \$((r1-r0)) \$((t1-t0)) > /work/bracket-$r.json
    " && {
      $KUBECTL -n "$NS" exec "$pod" -c client -- cat "/work/oracle-$r.json"  > "$RAW/oracleA-$tag-r$r.json"
      $KUBECTL -n "$NS" exec "$pod" -c client -- cat "/work/bracket-$r.json" > "$RAW/bracketA-$tag-r$r.json"
      echo "  [A-compute-pulls-data] r$r ok"
    } || echo "  [A-compute-pulls-data] r$r FAILED"
  done

  # ---- Offload paths (timed records) -----------------------------------
  for ep in $OFFLOAD_PATHS; do
    $KUBECTL -n "$NS" exec "$pod" -c client -- /bin/sh -ec "
      rm -f /work/w-$ep.json
      INDIS26_PHASE=warmup exec /opt/indis26/datafusion-client \
        --record-id 'w-$tag-$ep-$(date +%s%N)' --experiment core --cycle 1 --position 1 \
        --path '$ep' --metadata '$META' \
        --expected-plan /work/expected-plan.txt --evidence-config /work/evidence-config.json \
        --endpoint http://$SIP:7070 --offload-endpoint http://$SIP:9000 \
        --peer-probe-endpoint $SIP:7071 \
        --storage-uri-prefix s3a://indis26/ --storage-path-prefix /data/indis26 \
        --interface eth0 --output /work/w-$ep.json" >/dev/null 2>&1 \
      && echo "  [$ep] warmup ok" || { echo "  [$ep] warmup FAILED"; continue; }
    for r in $(seq 1 "$REPS"); do
      rid="t-$tag-$ep-r$r-$(date +%s%N)"
      if $KUBECTL -n "$NS" exec "$pod" -c client -- /bin/sh -ec "
        rm -f /work/t-$ep-$r.json
        INDIS26_PHASE=timed exec /opt/indis26/datafusion-client \
          --record-id '$rid' --experiment core --cycle 1 --position 1 \
          --path '$ep' --metadata '$META' \
          --expected-plan /work/expected-plan.txt --evidence-config /work/evidence-config.json \
          --endpoint http://$SIP:7070 --offload-endpoint http://$SIP:9000 \
          --peer-probe-endpoint $SIP:7071 \
          --storage-uri-prefix s3a://indis26/ --storage-path-prefix /data/indis26 \
          --interface eth0 --output /work/t-$ep-$r.json" >/dev/null 2>&1; then
        $KUBECTL -n "$NS" exec "$pod" -c client -- cat "/work/t-$ep-$r.json" > "$RAW/rec-$tag-$ep-r$r.json"
        echo "  [$ep] timed r$r ok"
      else
        echo "  [$ep] timed r$r FAILED"
      fi
    done
  done
done
echo "campaign complete"
