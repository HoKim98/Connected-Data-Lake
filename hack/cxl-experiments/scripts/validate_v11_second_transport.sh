#!/usr/bin/env bash
# V11 — SECOND transport instantiation of the same cross-address-space obligation
# set: a request-response (ping/echo) round-trip transport over the SAME shared
# CXL region and fixed-address mapping as the streaming handoff, discharging the
# same VM1-VM5 + publication-ordering obligations. Demonstrates the obligation
# set TRANSFERS across a structurally different transport (round-trip vs stream),
# not just the one streaming design. Reports zero-copy round-trip verification
# and rate across payload sizes.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"; OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V11:-30}"; COUNT="${COUNT:-2000}"; now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
echo "payload,trial,count,seconds,rc,ok" > "$OUT/validate_v11_second_transport.csv"
for PL in 256 4096 65536; do
  for ((t=1;t<=K;t++)); do
    C=$(region "v11.$$" 16M)
    "$RUN" init --path "$C" --size 16M >/dev/null 2>&1
    "$RUN" echo --path "$C" --size 16M >/dev/null 2>&1 & EP=$!
    sleep 0.15
    a=$(now); out=$("$RUN" ping --path "$C" --size 16M --count "$COUNT" --payload "$PL" 2>&1); rc=$?; b=$(now)
    ok=$(echo "$out" | grep -qE "verified $COUNT zero-copy round-trips" && echo 1 || echo 0)
    echo "$PL,$t,$COUNT,$(el $a $b),$rc,$ok" >> "$OUT/validate_v11_second_transport.csv"
    kill $EP 2>/dev/null; rm -f "$C"
  done
  echo "   payload=$PL done"
done
echo "   -> validate_v11_second_transport.csv"
