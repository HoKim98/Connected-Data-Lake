#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Measured cross-node network baselines on the 100G fabric (the realistic
# alternative to CXL co-location). Emits result data to target/experiments/dist/.
#   - iperf3 TCP: 1-stream and 8-stream throughput + CPU
#   - perftest RDMA: one-sided RDMA_Write / RDMA_Read bandwidth (RoCEv2)
# Auto-handles the perftest VERSION-MISMATCH gotcha: if the two nodes' perftest
# differ, it runs the peer's (older) ib_*_bw binary on BOTH ends (newer libs are
# backward compatible). See ../../../target/experiments/dist/perftest_provenance.log.
# Requires: iperf3 + perftest on both nodes; passwordless ssh to $PEER_HOST.
# Usage:  dist_baseline.sh
# ─────────────────────────────────────────────────────────────────────────────
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RESULTS="${EXP_RESULTS:-$REPO/target/experiments}"; BUILD="${EXP_BUILD:-$REPO/target/exp-build}"
OUT="$RESULTS/dist"; mkdir -p "$OUT" "$BUILD"
PEER_HOST="${PEER_HOST:-myhost2}"; PEER_IP="${PEER_IP:-10.0.0.2}"; LOCAL_IP="${LOCAL_IP:-10.0.0.1}"
LOCAL_DEV="${LOCAL_RDMA_DEV:-mlx5_0}"; PEER_DEV="${PEER_RDMA_DEV:-mlx5_0}"; GID="${GID_IDX:-3}"; PORT="${PORT:-18515}"

echo "== iperf3 TCP baselines ($PEER_IP <- $LOCAL_IP) =="
ssh -o BatchMode=yes "$PEER_HOST" 'pkill -x iperf3 2>/dev/null; nohup iperf3 -s >/tmp/iperf3s.log 2>&1 & echo iperf3-server' >/dev/null
for i in $(seq 1 20); do ssh -o BatchMode=yes "$PEER_HOST" 'ss -ltn 2>/dev/null | grep -q :5201' && break; done
iperf3 -c "$PEER_IP" -t 5 -J > "$OUT/iperf3_tcp.json"  2>/dev/null && echo "  1-stream -> iperf3_tcp.json"
iperf3 -c "$PEER_IP" -t 5 -P 8 -J > "$OUT/iperf3_p8.json" 2>/dev/null && echo "  8-stream -> iperf3_p8.json"
ssh -o BatchMode=yes "$PEER_HOST" 'pkill -x iperf3 2>/dev/null' >/dev/null

echo "== perftest RDMA bandwidth (RoCEv2, GID $GID) =="
VL=$(ib_write_bw --version 2>&1 | awk '/Version/{print $2}')
VP=$(ssh -o BatchMode=yes "$PEER_HOST" 'ib_write_bw --version 2>&1 | awk "/Version/{print \$2}"')
echo "  perftest local=$VL peer=$VP"
LBIN=ib_write_bw; RBIN=ib_read_bw
if [ "$VL" != "$VP" ]; then
  echo "  version mismatch -> using peer's binaries on both ends"
  scp -o BatchMode=yes -q "$PEER_HOST:/usr/bin/ib_write_bw" "$BUILD/ib_write_bw_peer"
  scp -o BatchMode=yes -q "$PEER_HOST:/usr/bin/ib_read_bw"  "$BUILD/ib_read_bw_peer"
  chmod +x "$BUILD/ib_write_bw_peer" "$BUILD/ib_read_bw_peer"
  LBIN="$BUILD/ib_write_bw_peer"; RBIN="$BUILD/ib_read_bw_peer"
fi
run_bw(){ # <local_bin> <remote_binname> <label> <outlog>
  local lb="$1" rb="$2" label="$3" log="$4"
  ( timeout 30 "$lb" -d "$LOCAL_DEV" -i 1 -x "$GID" -F --report_gbits -D 5 -p "$PORT" > "$log" 2>&1 ) &
  for i in $(seq 1 20); do grep -q "Waiting for client" "$log" 2>/dev/null && break; done
  ssh -o BatchMode=yes "$PEER_HOST" "timeout 25 $rb -d $PEER_DEV -i 1 -x $GID -F --report_gbits -D 5 -p $PORT $LOCAL_IP 2>&1" \
    | awk '/[0-9]+ +[0-9]+.*[0-9]/{bw=$4} END{printf "  %s: %s Gb/s avg\n","'"$label"'",bw}'
  wait
}
run_bw "$LBIN" "$(basename "$LBIN")" "RDMA_Write" "$OUT/ibwrite_srv.log"
run_bw "$RBIN" "$(basename "$RBIN")" "RDMA_Read"  "$OUT/ibread_srv.log"
echo "== baselines written to $OUT =="
