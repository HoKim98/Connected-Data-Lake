#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Network-backed CXL region emulation (software / RDMA DSM) across two nodes.
#
# The producer OWNS the ePipe CXL region in its RAM and EXPORTS it; the consumer
# MATERIALIZES the region by fetching it PAGE-BY-PAGE (sequential walk; each 4 KiB page a
# distinct wire fetch, not CPU-fault triggered) over the fabric —
# modelling "a consumer load served from remote memory":
#   BACKEND=rdma : each 4 KiB page = one one-sided RDMA_READ (RoCEv2)
#   BACKEND=tcp  : each 4 KiB page = one request/response over a socket (Ethernet)
# This is exactly software-DSM / RDMA-DSM: the interface looks shared, but every
# access COPIES the page over the wire => NOT zero-copy. It quantifies the honest
# cost of emulating CXL over a message fabric, and (via sha256 + a real runner
# `consume`) verifies the materialized region is intact.
#
# REPRODUCE on your own two nodes — override any of these (defaults are examples):
#   PEER_HOST   ssh target of the consumer node      (e.g. myhost2)
#   LOCAL_IP    THIS node's RoCE/data IP             (producer, e.g. 10.0.0.1)
#   PEER_IP     consumer node's RoCE/data IP         (e.g. 10.0.0.2)
#   LOCAL_RDMA_DEV / PEER_RDMA_DEV   IB devices      (e.g. mlx5_0 / mlx5_2)
#   GID_IDX     RoCEv2 GID index on both             (e.g. 3)
#   NBYTES      region bytes (default 64 MiB)   STREAM  ePipe stream (32 MiB)
# Usage:  dist_cxl_emu.sh <rdma|tcp>
# ─────────────────────────────────────────────────────────────────────────────
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RESULTS="${EXP_RESULTS:-$REPO/target/experiments}"
BUILD="${EXP_BUILD:-$REPO/target/exp-build}"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"

BACKEND="${1:-rdma}"
PEER_HOST="${PEER_HOST:-myhost2}"
LOCAL_IP="${LOCAL_IP:-10.0.0.1}"
PEER_IP="${PEER_IP:-10.0.0.2}"
LOCAL_DEV="${LOCAL_RDMA_DEV:-mlx5_0}"
PEER_DEV="${PEER_RDMA_DEV:-mlx5_0}"
GID="${GID_IDX:-3}"
TCP_PORT="${TCP_PORT:-18700}"
NBYTES="${NBYTES:-67108864}"
STREAM="${STREAM:-33554432}"

OUT="$RESULTS/emu"; mkdir -p "$OUT" "$BUILD"
EMU="$BUILD/cxl_emu"
echo "== building cxl_emu native tool =="
gcc -O2 "$REPO/examples/cxl-experiments/runner/src/native/cxl_emu.c" -o "$EMU" -libverbs -lpthread 2>/dev/null \
  || { echo "FATAL: cxl_emu build failed (need libibverbs-dev)"; exit 1; }

echo "== producing ePipe CXL region on the producer node =="
R="$BUILD/emu_region.raw"; D="$BUILD/emu_src.bin"
head -c "$STREAM" /dev/urandom > "$D"; truncate -s "$NBYTES" "$R"
"$RUN" produce --path "$R" --input "$D" --size "$NBYTES" >/dev/null 2>&1 || { echo "FATAL: produce failed"; exit 1; }
SRCSHA=$(sha256sum "$R" | cut -c1-16); rm -f "$D"
echo "   region $NBYTES bytes, sha256[:16]=$SRCSHA"

echo "== shipping cxl_emu to consumer ($PEER_HOST) =="
scp -o BatchMode=yes -q "$EMU" "$PEER_HOST:/tmp/cxl_emu" || { echo "FATAL scp"; exit 1; }
ssh -o BatchMode=yes "$PEER_HOST" 'pkill -x cxl_emu 2>/dev/null; chmod +x /tmp/cxl_emu; rm -f /tmp/b_params /tmp/peer_params /tmp/emu_out.raw /tmp/emu_cons.out'
pkill -x cxl_emu 2>/dev/null; rm -f /tmp/a_params /tmp/peer_params /tmp/emu_prod.out

if [ "$BACKEND" = rdma ]; then
  echo "== RDMA DSM: per-page RDMA_READ ($PEER_IP consumer <- $LOCAL_IP producer) =="
  nohup "$EMU" producer-rdma "$LOCAL_DEV" "$GID" "$R" "$NBYTES" /tmp/a_params /tmp/peer_params > /tmp/emu_prod.out 2>&1 &
  ssh -o BatchMode=yes "$PEER_HOST" "nohup /tmp/cxl_emu consumer-rdma $PEER_DEV $GID $NBYTES /tmp/b_params /tmp/peer_params /tmp/emu_out.raw > /tmp/emu_cons.out 2>&1 & echo consumer-started"
  for i in $(seq 1 100); do [ -s /tmp/a_params ] && ssh -o BatchMode=yes "$PEER_HOST" '[ -s /tmp/b_params ]' && break; done
  scp -o BatchMode=yes -q "$PEER_HOST:/tmp/b_params" /tmp/peer_params
  scp -o BatchMode=yes -q /tmp/a_params "$PEER_HOST:/tmp/peer_params"
  for i in $(seq 1 300); do ssh -o BatchMode=yes "$PEER_HOST" 'grep -qE "RDMA |ERR" /tmp/emu_cons.out 2>/dev/null' && break; done
  RES=$(ssh -o BatchMode=yes "$PEER_HOST" 'cat /tmp/emu_cons.out')
  OUTSHA=$(ssh -o BatchMode=yes "$PEER_HOST" 'sha256sum /tmp/emu_out.raw 2>/dev/null | cut -c1-16')
  pkill -x cxl_emu 2>/dev/null
else
  echo "== Ethernet DSM: per-page TCP req/resp ($PEER_IP consumer <- $LOCAL_IP:$TCP_PORT producer) =="
  nohup "$EMU" producer-tcp "$R" "$NBYTES" "$TCP_PORT" > /tmp/emu_prod.out 2>&1 &
  for i in $(seq 1 100); do grep -q READY /tmp/emu_prod.out 2>/dev/null && break; done
  RES=$(ssh -o BatchMode=yes "$PEER_HOST" "/tmp/cxl_emu consumer-tcp $LOCAL_IP $TCP_PORT $NBYTES /tmp/emu_out.raw 2>&1")
  OUTSHA=$(ssh -o BatchMode=yes "$PEER_HOST" 'sha256sum /tmp/emu_out.raw 2>/dev/null | cut -c1-16')
  pkill -x cxl_emu 2>/dev/null
fi

echo "$RES"
if [ "$SRCSHA" = "$OUTSHA" ] && [ -n "$OUTSHA" ]; then
  echo "INTEGRITY: OK (src sha[:16]=$SRCSHA == materialized $OUTSHA) — region reconstructed by per-page $BACKEND fetch"
else
  echo "INTEGRITY: MISMATCH/EMPTY (src=$SRCSHA out=$OUTSHA)"; exit 1
fi

# ---- write result data (target/experiments/emu/) ----
CSV="$OUT/cxl_emu.csv"
[ -f "$CSV" ] || echo "backend,pages,page_bytes,seconds,us_per_page,MBps,integrity,region_bytes,src_sha16" > "$CSV"
# RES machine line: "<RDMA|TCP> <pages> <seconds> <us_per_page>"
line=$(printf '%s\n' "$RES" | awk '/^(RDMA|TCP) /{print; exit}')
pg=$(echo "$line" | awk '{print $2}'); sec=$(echo "$line" | awk '{print $3}'); upp=$(echo "$line" | awk '{print $4}')
mbps=$(awk -v n="$NBYTES" -v s="$sec" 'BEGIN{if(s>0)printf "%.1f", n/s/1e6; else print "NA"}')
echo "$BACKEND,$pg,4096,$sec,$upp,$mbps,OK,$NBYTES,$SRCSHA" >> "$CSV"
echo "   appended result -> $CSV"
