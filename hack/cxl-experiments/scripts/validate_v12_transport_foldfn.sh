#!/usr/bin/env bash
# V12 — MEASURED copy-elimination benefit. Run the ACTUAL zero-copy transport
# (produce | consume) under both integrity folds, interleaved in one session
# with the verifying copy-pipe and the raw pipe, so every comparison is paired
# and within-session.
#
# Conditions per trial (same 256 MiB warm payload, 16 MiB pool forces overlap):
#   fold_ceiling_fnv     : exp-fnvfold   < BIG           (fold only, no transport)
#   fold_ceiling_crc     : exp-crc32cfold < BIG
#   checksummed_pipe_fnv : cat BIG | exp-fnvfold         (copy transport + verify)
#   checksummed_pipe_crc : cat BIG | exp-crc32cfold
#   zerocopy_fnv         : produce --fold fnv    | consume --fold fnv
#   zerocopy_crc         : produce --fold crc32c | consume --fold crc32c
#   raw_pipe             : cat BIG | cat                 (copy, NO verification)
#
# Key comparison: zerocopy_crc vs checksummed_pipe_crc. Under a cheap (hardware)
# fold the verification cost nearly vanishes, so the residual difference is the
# COPY the zero-copy path removes. If zerocopy_crc > checksummed_pipe_crc, the
# copy-elimination benefit is MEASURED end-to-end, not projected.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
BIN="$REPO/target/production"; OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V12:-30}"; STREAM="${STREAM:-268435456}"   # 256 MiB
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
for b in exp-fnvfold exp-crc32cfold; do [ -x "$BIN/$b" ] || { echo "FATAL: $b missing"; exit 1; }; done
[ -x "$RUN" ] || { echo "FATAL: runner missing"; exit 1; }
BIG="$TMP/v12big.bin"; head -c "$STREAM" /dev/urandom > "$BIG"; cat "$BIG" >/dev/null
zc(){ # $1 = fold
  local c; c=$(region "v12.$1" 16M)
  "$RUN" produce --path "$c" --input "$BIG" --size 16M --fold "$1" >/dev/null 2>&1 & local p=$!
  "$RUN" consume --path "$c" --size 16M --fold "$1" >/dev/null 2>&1; local cr=$?
  wait $p; rm -f "$c"; return $cr; }
echo "trial,condition,seconds,bytes" > "$OUT/validate_v12_transport_foldfn.csv"
echo "== V12: K=$K interleaved transport fold-cost, stream=$STREAM =="
for ((t=1;t<=K;t++)); do
  a=$(now); "$BIN/exp-fnvfold"    < "$BIG" >/dev/null; b=$(now); echo "$t,fold_ceiling_fnv,$(el $a $b),$STREAM" >> "$OUT/validate_v12_transport_foldfn.csv"
  a=$(now); "$BIN/exp-crc32cfold" < "$BIG" >/dev/null; b=$(now); echo "$t,fold_ceiling_crc,$(el $a $b),$STREAM" >> "$OUT/validate_v12_transport_foldfn.csv"
  a=$(now); cat "$BIG" | "$BIN/exp-fnvfold"    >/dev/null; b=$(now); echo "$t,checksummed_pipe_fnv,$(el $a $b),$STREAM" >> "$OUT/validate_v12_transport_foldfn.csv"
  a=$(now); cat "$BIG" | "$BIN/exp-crc32cfold" >/dev/null; b=$(now); echo "$t,checksummed_pipe_crc,$(el $a $b),$STREAM" >> "$OUT/validate_v12_transport_foldfn.csv"
  a=$(now); zc fnv;    b=$(now); echo "$t,zerocopy_fnv,$(el $a $b),$STREAM" >> "$OUT/validate_v12_transport_foldfn.csv"
  a=$(now); zc crc32c; b=$(now); echo "$t,zerocopy_crc,$(el $a $b),$STREAM" >> "$OUT/validate_v12_transport_foldfn.csv"
  a=$(now); cat "$BIG" | cat >/dev/null; b=$(now); echo "$t,raw_pipe,$(el $a $b),$STREAM" >> "$OUT/validate_v12_transport_foldfn.csv"
done
rm -f "$BIG"; echo "   -> validate_v12_transport_foldfn.csv ($(($(wc -l < "$OUT/validate_v12_transport_foldfn.csv")-1)) rows)"
