#!/usr/bin/env bash
# V6 — ALL throughput/fold conditions in ONE interleaved measurement session, so
# every cross-condition comparison (the ~6% verifying-baseline deficit, the ~4.1x
# raw-pipe ratio) carries a valid within-session paired interval. Resolves the
# cross-session artifact between the separate throughput (n=40) and fold-cost
# (n=30) sessions (555.2 vs 549.8; pipe 2293 vs 2279.5).
#
# Conditions per interleaved trial (same 256 MiB warm payload, 16 MiB pool):
#   zerocopy         : produce || consume            (0-copy transport, folds twice)
#   pipe             : cat BIG | cat                 (2-copy transport, NO verify)
#   socket           : socat TCP loopback            (2-copy + TCP, NO verify)
#   fold_ceiling     : exp-fnvfold < BIG             (one FNV pass, no transport)
#   checksummed_pipe : cat BIG | exp-fnvfold         (copy transport that verifies once)
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
BIN="$REPO/target/production"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V6:-40}"; WARMUP="${WARMUP:-3}"; STREAM="${STREAM:-268435456}"; REGION="${REGION:-16M}"
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
[ -x "$RUN" ] || { echo "FATAL: runner missing"; exit 1; }
[ -x "$BIN/exp-fnvfold" ] || { echo "FATAL: exp-fnvfold missing"; exit 1; }
BIG="$TMP/v6big.bin"; head -c "$STREAM" /dev/urandom > "$BIG"; cat "$BIG" >/dev/null
echo "trial,warmup,condition,seconds,bytes" > "$OUT/validate_v6_interleaved.csv"
sp=35711
echo "== V6: K=$K interleaved trials (+$WARMUP warmup), stream=$STREAM region=$REGION =="
for ((t=1;t<=K+WARMUP;t++)); do
  wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)
  # zerocopy
  C=$(region "v6.$$" "$REGION")
  a=$(now); "$RUN" produce --path "$C" --input "$BIG" --size "$REGION" >/dev/null 2>&1 & P=$!
  "$RUN" consume --path "$C" --size "$REGION" >/dev/null 2>&1; cr=$?; wait $P; pr=$?; b=$(now)
  [ "$pr" = 0 ] && [ "$cr" = 0 ] && echo "$t,$wu,zerocopy,$(el $a $b),$STREAM" >> "$OUT/validate_v6_interleaved.csv"
  rm -f "$C"
  # pipe (== raw_pipe: 2 copies, no verify)
  a=$(now); cat "$BIG" | cat >/dev/null; b=$(now); echo "$t,$wu,pipe,$(el $a $b),$STREAM" >> "$OUT/validate_v6_interleaved.csv"
  # socket
  port=$((sp + (t % 100)))
  socat -u TCP-LISTEN:$port,reuseaddr - >/dev/null 2>&1 & SL=$!
  for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$port " && break; sleep 0.02; done
  if kill -0 $SL 2>/dev/null; then
    a=$(now); socat -u "FILE:$BIG" "TCP:127.0.0.1:$port" >/dev/null 2>&1; b=$(now); wait $SL 2>/dev/null
    echo "$t,$wu,socket,$(el $a $b),$STREAM" >> "$OUT/validate_v6_interleaved.csv"
  else kill -9 $SL 2>/dev/null; fi
  # fold_ceiling
  a=$(now); "$BIN/exp-fnvfold" < "$BIG" >/dev/null; b=$(now); echo "$t,$wu,fold_ceiling,$(el $a $b),$STREAM" >> "$OUT/validate_v6_interleaved.csv"
  # checksummed_pipe
  a=$(now); cat "$BIG" | "$BIN/exp-fnvfold" >/dev/null; b=$(now); echo "$t,$wu,checksummed_pipe,$(el $a $b),$STREAM" >> "$OUT/validate_v6_interleaved.csv"
done
rm -f "$BIG"
echo "   -> validate_v6_interleaved.csv ($(($(wc -l < "$OUT/validate_v6_interleaved.csv")-1)) rows)"
