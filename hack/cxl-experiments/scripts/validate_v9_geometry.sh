#!/usr/bin/env bash
# V9 — payload-size / slab-geometry sensitivity: is the fold-bound reading an
# artifact of the single operating point (64 KiB slots, 16 MiB pool, 256 MiB
# stream)? Sweep slot (chunk) size and stream size; report zero-copy throughput.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"; OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V9:-20}"; now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
echo "chunk,region,stream,trial,seconds,bytes,ok" > "$OUT/validate_v9_geometry.csv"
for STREAM in 268435456; do
  BIG="$TMP/v9.bin"; head -c "$STREAM" /dev/urandom > "$BIG"; cat "$BIG" >/dev/null
  for CHUNK in 16384 65536 262144 1048576; do
    REGION=16M
    for ((t=1;t<=K;t++)); do
      C=$(region "v9.$$" "$REGION")
      a=$(now); "$RUN" produce --path "$C" --input "$BIG" --size "$REGION" --chunk-size "$CHUNK" >/dev/null 2>&1 & P=$!
      "$RUN" consume --path "$C" --size "$REGION" --chunk-size "$CHUNK" >/dev/null 2>&1; cr=$?; wait $P; pr=$?; b=$(now)
      ok=$([ "$pr" = 0 ] && [ "$cr" = 0 ] && echo 1 || echo 0)
      echo "$CHUNK,$REGION,$STREAM,$t,$(el $a $b),$STREAM,$ok" >> "$OUT/validate_v9_geometry.csv"
      rm -f "$C"
    done
  done
  rm -f "$BIG"
done
echo "   -> validate_v9_geometry.csv"
