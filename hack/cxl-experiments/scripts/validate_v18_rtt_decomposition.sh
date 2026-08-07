#!/usr/bin/env bash
# V18 — per-handoff LATENCY DECOMPOSITION across three arms in ONE session:
#   zerocopy_rt  : the in-place shared-window handoff (wasm-direct guest
#                  ping/echo; no staging copy, no kernel crossing per message)
#   shmstage_rt  : exp-rttshm — the one-copy-per-hop shared-window STAGING
#                  class (payload staged private<->window; no kernel crossing)
#   socket_rt    : exp-rttbaseline — copy echo over a UNIX socketpair
#                  (staging copies + kernel crossings per message)
# zerocopy vs shmstage isolates the staging-copy cost; shmstage vs socket
# isolates the kernel-crossing cost. All three arms generate and verify the
# same pattern with byte-wise semantics, so verification is symmetric.
# The payload sweep adds 1 KiB and 2 KiB to locate the small-message crossover.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
GUEST="${GUEST:-$REPO/target/release/libdemo_cxl_guest.so}"
BIN="$REPO/target/production"; OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V18:-20}"; SZ="${SZ_V18:-64M}"
PAYLOADS=(256 1024 2048 4096 65536 1048576)
[ -x "$RUN" ] || { echo "FATAL: runner missing"; exit 1; }
[ -x "$BIN/exp-rttbaseline" ] || { echo "FATAL: exp-rttbaseline missing"; exit 1; }
[ -x "$BIN/exp-rttshm" ] || { echo "FATAL: exp-rttshm missing"; exit 1; }
[ -e "$GUEST" ] || { echo "FATAL: guest .so missing"; exit 1; }
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
CSV="$OUT/validate_v18_rtt_decomposition.csv"
echo "trial,payload,condition,us_per_rt,count" > "$CSV"
uname -r > "$OUT/validate_v18_kernel.txt"
echo "== V18: K=$K, 3-arm latency decomposition, kernel $(uname -r) =="
for P in "${PAYLOADS[@]}"; do
  C=$(( 134217728 / P )); [ $C -gt 20000 ] && C=20000; [ $C -lt 100 ] && C=100
  for ((t=1;t<=K;t++)); do
    # --- arm 1: in-place guest handoff (startup-subtracted) ---
    F=$(region "v18.$P" "$SZ")
    "$RUN" init --path "$F" --size "$SZ" --payload "$P" --guest "$GUEST" >/dev/null 2>&1 || { echo "init fail P=$P"; continue; }
    "$RUN" echo --path "$F" --size "$SZ" --guest "$GUEST" >/dev/null 2>&1 & e0=$!
    a=$(now); "$RUN" ping --path "$F" --size "$SZ" --guest "$GUEST" --count 0 --payload "$P" >/dev/null 2>&1; b=$(now); wait $e0 2>/dev/null
    w0=$(el $a $b)
    "$RUN" echo --path "$F" --size "$SZ" --guest "$GUEST" >/dev/null 2>&1 & eC=$!
    a=$(now); "$RUN" ping --path "$F" --size "$SZ" --guest "$GUEST" --count "$C" --payload "$P" >/dev/null 2>&1; b=$(now); wait $eC 2>/dev/null
    wC=$(el $a $b)
    zc_us=$(awk -v w0="$w0" -v wC="$wC" -v c="$C" 'BEGIN{printf "%.4f",(wC-w0)/c*1e6}')
    echo "$t,$P,zerocopy_rt,$zc_us,$C" >> "$CSV"
    rm -f "$F"
    # --- arm 2: shared-window staging echo (internal timing) ---
    shm_us=$("$BIN/exp-rttshm" "$P" "$C" | awk '{print $2}')
    echo "$t,$P,shmstage_rt,$shm_us,$C" >> "$CSV"
    # --- arm 3: socketpair copy echo (internal timing) ---
    sock_us=$("$BIN/exp-rttbaseline" "$P" "$C" | awk '{print $2}')
    echo "$t,$P,socket_rt,$sock_us,$C" >> "$CSV"
  done
  echo "   payload=$P done (count=$C)"
done
echo "   -> $(basename "$CSV") ($(($(wc -l < "$CSV")-1)) rows)"
