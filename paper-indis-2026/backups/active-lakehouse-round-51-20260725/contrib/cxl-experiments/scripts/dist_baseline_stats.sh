#!/usr/bin/env bash
# Axis-1 interconnect baselines with n>=30 per condition, for statistical testing.
# TCP: one 30 s iperf3 run yields 30 one-second interval samples (1- and 8-stream).
# RDMA: 30 short perftest trials each (RDMA_Write / RDMA_Read), version-matched.
# Writes per-trial data -> dist/baseline_trials.csv (fabric,trial,gbps).
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RESULTS="${EXP_RESULTS:-$REPO/target/experiments}"; BUILD="${EXP_BUILD:-$REPO/target/exp-build}"
OUT="$RESULTS/dist"; mkdir -p "$OUT" "$BUILD"
PEER_HOST="${PEER_HOST:-myhost2}"; PEER_IP="${PEER_IP:-10.0.0.2}"; LOCAL_IP="${LOCAL_IP:-10.0.0.1}"
LOCAL_DEV="${LOCAL_RDMA_DEV:-mlx5_0}"; PEER_DEV="${PEER_RDMA_DEV:-mlx5_0}"; GID="${GID_IDX:-3}"; PORT="${PORT:-18517}"
N="${N_TRIALS:-30}"
CSV="$OUT/baseline_trials.csv"; echo "fabric,trial,gbps" > "$CSV"

echo "== TCP (iperf3, ${N}x 1-second intervals) =="
ssh -o BatchMode=yes "$PEER_HOST" 'pkill -x iperf3 2>/dev/null; nohup iperf3 -s >/tmp/is.log 2>&1 & echo s' >/dev/null
for i in $(seq 1 20); do ssh -o BatchMode=yes "$PEER_HOST" 'ss -ltn 2>/dev/null | grep -q :5201' && break; done
for streams in 1 8; do
  iperf3 -c "$PEER_IP" -t "$N" -P "$streams" -J 2>/dev/null > "$BUILD/ip_$streams.json"
  python3 - "$BUILD/ip_$streams.json" "$streams" "$CSV" <<'PY'
import json,sys
j=json.load(open(sys.argv[1])); s=sys.argv[2]; csv=open(sys.argv[3],"a")
ivs=j.get("intervals",[])[:30]
for k,iv in enumerate(ivs,1):
    gbps=iv["sum"]["bits_per_second"]/1e9
    csv.write(f"tcp{s},{k},{gbps:.4f}\n")
PY
  echo "  tcp$streams: $(grep -c "^tcp$streams," "$CSV") samples"
done
ssh -o BatchMode=yes "$PEER_HOST" 'pkill -x iperf3 2>/dev/null' >/dev/null

echo "== RDMA (perftest, ${N}x trials each; version-matched) =="
VL=$(ib_write_bw --version 2>&1 | awk '/Version/{print $2}')
VP=$(ssh -o BatchMode=yes "$PEER_HOST" 'ib_write_bw --version 2>&1 | awk "/Version/{print \$2}"')
LW=ib_write_bw; LR=ib_read_bw; RW=ib_write_bw; RR=ib_read_bw
if [ "$VL" != "$VP" ]; then
  scp -o BatchMode=yes -q "$PEER_HOST:/usr/bin/ib_write_bw" "$BUILD/ibw"; scp -o BatchMode=yes -q "$PEER_HOST:/usr/bin/ib_read_bw" "$BUILD/ibr"
  chmod +x "$BUILD/ibw" "$BUILD/ibr"; LW="$BUILD/ibw"; LR="$BUILD/ibr"
fi
rdma_trials(){ # <local_bin> <remote_binname> <label>
  local lb="$1" rb="$2" label="$3" t bw
  for t in $(seq 1 "$N"); do
    ( timeout 20 "$lb" -d "$LOCAL_DEV" -i 1 -x "$GID" -F --report_gbits -D 1 -p "$PORT" >"$BUILD/s.log" 2>&1 ) &
    for i in $(seq 1 30); do grep -q "Waiting for client" "$BUILD/s.log" 2>/dev/null && break; done
    bw=$(ssh -o BatchMode=yes "$PEER_HOST" "timeout 15 $rb -d $PEER_DEV -i 1 -x $GID -F --report_gbits -D 1 -p $PORT $LOCAL_IP 2>/dev/null" \
         | awk '/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+/{v=$4} END{print v}')
    wait 2>/dev/null
    [ -n "$bw" ] && echo "$label,$t,$bw" >> "$CSV"
  done
  echo "  $label: $(grep -c "^$label," "$CSV") samples"
}
rdma_trials "$LW" "$(basename "$LW")" rdma_write
rdma_trials "$LR" "$(basename "$LR")" rdma_read
echo "== baseline_trials.csv complete ($(($(wc -l < "$CSV")-1)) rows) =="
