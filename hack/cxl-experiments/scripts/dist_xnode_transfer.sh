#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Cross-physical-node ePipe region transfer, then consume+verify on the peer.
# Produces the region on THIS node, ships the *completed* region to the peer via:
#   scp  : SSH copy (transport realism = none; portability check)
#   rdma : raw-verbs RDMA_WRITE_WITH_IMM over RoCEv2 (genuine RDMA transfer)
# then runs the real runner `consume` on the peer (rc=0, checksum) and checks the
# region is byte-identical (sha256). HONEST: cross-node is NOT zero-copy (the wire
# copy is real); this validates wire-format portability across separate machines.
# Usage:  dist_xnode_transfer.sh <scp|rdma>
# ─────────────────────────────────────────────────────────────────────────────
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
BUILD="${EXP_BUILD:-$REPO/target/exp-build}"
RESULTS="${EXP_RESULTS:-$REPO/target/experiments}"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"
MODE="${1:-rdma}"
PEER_HOST="${PEER_HOST:-myhost2}"; PEER_IP="${PEER_IP:-10.0.0.2}"
LOCAL_DEV="${LOCAL_RDMA_DEV:-mlx5_0}"; PEER_DEV="${PEER_RDMA_DEV:-mlx5_0}"; GID="${GID_IDX:-3}"
N="${NBYTES:-67108864}"; STREAM="${STREAM:-33554432}"
mkdir -p "$BUILD" "$RESULTS/dist"

R="$BUILD/xnode_region.raw"; D="$BUILD/xnode_src.bin"
head -c "$STREAM" /dev/urandom > "$D"; truncate -s "$N" "$R"
"$RUN" produce --path "$R" --input "$D" --size "$N" 2>&1 | grep -E "produce:"; rm -f "$D"
SRCSHA=$(sha256sum "$R" | cut -c1-16); echo "src region sha[:16]=$SRCSHA"
scp -o BatchMode=yes -q "$RUN" "$PEER_HOST:/tmp/cxl-guest-runner"
[ "$MODE" = rdma ] && { gcc -O2 "$REPO/examples/cxl-experiments/runner/src/native/rdma_xfer.c" -o "$BUILD/rdma_xfer" -libverbs 2>/dev/null || { echo "FATAL rdma_xfer build"; exit 1; }; }

# One transfer + consume + verify attempt. Returns 0 iff peer rc=0 AND byte-identical.
# The raw-verbs RDMA_WRITE is a single unpipelined op with no retry, so on an untuned
# lossy RoCE fabric an individual attempt occasionally errors at the transport layer
# (fail-closed: consume never accepts a partial region). We retry the *transfer* to
# measure the portability claim (does the on-region format reconstruct+verify?),
# separately from that transport-layer transient. scp is deterministic (1 attempt).
attempt_once(){
  ssh -o BatchMode=yes "$PEER_HOST" 'pkill -x rdma_xfer 2>/dev/null; rm -f /tmp/xnode_region.raw'
  if [ "$MODE" = scp ]; then
    scp -o BatchMode=yes -q "$R" "$PEER_HOST:/tmp/xnode_region.raw" || return 1
  else
    scp -o BatchMode=yes -q "$BUILD/rdma_xfer" "$PEER_HOST:/tmp/rdma_xfer"
    rm -f /tmp/a_params /tmp/peer_params
    ssh -o BatchMode=yes "$PEER_HOST" 'chmod +x /tmp/rdma_xfer; rm -f /tmp/b_params /tmp/peer_params'
    ssh -o BatchMode=yes "$PEER_HOST" "nohup /tmp/rdma_xfer recv $PEER_DEV $GID $N /tmp/xnode_region.raw /tmp/b_params /tmp/peer_params > /tmp/xnode_recv.out 2>&1 & echo r" >/dev/null
    nohup "$BUILD/rdma_xfer" send "$LOCAL_DEV" "$GID" "$N" "$R" /tmp/a_params /tmp/peer_params > "$BUILD/xnode_send.out" 2>&1 &
    for i in $(seq 1 100); do [ -s /tmp/a_params ] && ssh -o BatchMode=yes "$PEER_HOST" '[ -s /tmp/b_params ]' && break; done
    scp -o BatchMode=yes -q "$PEER_HOST:/tmp/b_params" /tmp/peer_params
    scp -o BatchMode=yes -q /tmp/a_params "$PEER_HOST:/tmp/peer_params"
    for i in $(seq 1 200); do grep -q SENDDONE "$BUILD/xnode_send.out" 2>/dev/null && break; done
  fi
  local RES
  RES=$(ssh -o BatchMode=yes "$PEER_HOST" 'chmod +x /tmp/cxl-guest-runner; sudo -n sh -c "echo 128 > /proc/sys/vm/nr_hugepages" 2>/dev/null; ulimit -l unlimited 2>/dev/null; OUTSHA=$(sha256sum /tmp/xnode_region.raw 2>/dev/null | cut -c1-16); /tmp/cxl-guest-runner consume --path /tmp/xnode_region.raw --size 64M 2>&1 | grep -E "consume:"; echo "rc=${PIPESTATUS[0]} peer_sha=$OUTSHA"')
  echo "$RES"
  echo "$RES" | grep -q "rc=0" && echo "$RES" | grep -q "peer_sha=$SRCSHA"
}

RETRIES="${RETRIES:-3}"; [ "$MODE" = scp ] && RETRIES=1
XCSV="$RESULTS/dist/xnode_trials.csv"; [ -f "$XCSV" ] || echo "mode,result,attempts,src_sha16" > "$XCSV"
att=0; okflag=0
while [ "$att" -lt "$RETRIES" ]; do
  att=$((att+1)); echo "== $MODE transfer+consume attempt $att/$RETRIES =="
  if attempt_once; then okflag=1; break; fi
  echo "  attempt $att failed (transport-layer; retrying)"
done
if [ "$okflag" = 1 ]; then
  echo "XNODE-$MODE: OK on attempt $att (rc=0, byte-identical $SRCSHA) — NOT zero-copy cross-node; wire-format portable"
  echo "$MODE,OK,$att,$SRCSHA" >> "$XCSV"; exit 0
else
  echo "XNODE-$MODE: FAILED after $att attempts"; echo "$MODE,FAIL,$att,$SRCSHA" >> "$XCSV"; exit 1
fi
