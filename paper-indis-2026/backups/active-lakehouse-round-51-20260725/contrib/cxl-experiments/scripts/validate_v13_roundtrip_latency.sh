#!/usr/bin/env bash
# V13 — per-handoff LATENCY of the request-response transport across a payload
# sweep, zero-copy shared-region vs a copy-based socket round-trip. This is the
# second transport (bidirectional), now with NO hardcoded payload cap: slots are
# sized to the payload at init, so the sweep runs 256 B .. 1 MiB.
#
# For each payload P and trial:
#   zerocopy_rt : (wall(ping,count=C) - wall(ping,count=0)) / C   [startup-subtracted]
#                 -> marginal per-round-trip latency of the in-place handoff.
#   socket_rt   : exp-rttbaseline P C  -> per-round-trip latency of a copy echo
#                 over a UNIX socketpair (payload copied user<->kernel each way).
# Both exclude process startup, so the comparison is fair. The in-place handoff's
# advantage should grow with payload, where the copy cost the baseline pays grows.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
GUEST="${GUEST:-$REPO/target/release/libdemo_cxl_guest.so}"
BIN="$REPO/target/production"; OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V13:-20}"; SZ="${SZ_V13:-64M}"
PAYLOADS=(256 4096 65536 1048576)
[ -x "$RUN" ] || { echo "FATAL: runner missing"; exit 1; }
[ -x "$BIN/exp-rttbaseline" ] || { echo "FATAL: exp-rttbaseline missing"; exit 1; }
[ -e "$GUEST" ] || { echo "FATAL: guest .so missing"; exit 1; }
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
echo "trial,payload,condition,us_per_rt,count" > "$OUT/validate_v13_roundtrip_latency.csv"
echo "== V13: K=$K, payload sweep, zero-copy vs socket round-trip latency =="
for P in "${PAYLOADS[@]}"; do
  # count sized to a ~128 MiB one-way byte budget, clamped.
  C=$(( 134217728 / P )); [ $C -gt 20000 ] && C=20000; [ $C -lt 100 ] && C=100
  for ((t=1;t<=K;t++)); do
    F=$(region "v13.$P" "$SZ")
    "$RUN" init --path "$F" --size "$SZ" --payload "$P" --guest "$GUEST" >/dev/null 2>&1 || { echo "init fail P=$P"; continue; }
    # startup-only ping (count=0): pure attach+shutdown cost.
    "$RUN" echo --path "$F" --size "$SZ" --guest "$GUEST" >/dev/null 2>&1 & e0=$!
    a=$(now); "$RUN" ping --path "$F" --size "$SZ" --guest "$GUEST" --count 0 --payload "$P" >/dev/null 2>&1; b=$(now); wait $e0 2>/dev/null
    w0=$(el $a $b)
    # count=C ping.
    "$RUN" echo --path "$F" --size "$SZ" --guest "$GUEST" >/dev/null 2>&1 & eC=$!
    a=$(now); "$RUN" ping --path "$F" --size "$SZ" --guest "$GUEST" --count "$C" --payload "$P" >/dev/null 2>&1; b=$(now); wait $eC 2>/dev/null
    wC=$(el $a $b)
    zc_us=$(awk -v w0="$w0" -v wC="$wC" -v c="$C" 'BEGIN{printf "%.4f",(wC-w0)/c*1e6}')
    echo "$t,$P,zerocopy_rt,$zc_us,$C" >> "$OUT/validate_v13_roundtrip_latency.csv"
    # socket copy baseline (internal timing excludes startup).
    base_us=$("$BIN/exp-rttbaseline" "$P" "$C" | awk '{print $2}')
    echo "$t,$P,socket_rt,$base_us,$C" >> "$OUT/validate_v13_roundtrip_latency.csv"
    rm -f "$F"
  done
  echo "   payload=$P done (count=$C)"
done
echo "   -> validate_v13_roundtrip_latency.csv ($(($(wc -l < "$OUT/validate_v13_roundtrip_latency.csv")-1)) rows)"
