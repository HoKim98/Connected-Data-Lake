#!/usr/bin/env bash
# V8 — the 6%/583-ceiling is FNV-specific, not a transport property. Repeat the
# fold-cost decomposition under a HARDWARE-ACCELERATED integrity function
# (CRC32C via SSE4.2) alongside the byte-wise FNV, all interleaved in one session.
# Conditions per trial (same 256 MiB warm payload):
#   fold_ceiling_fnv     : exp-fnvfold < BIG
#   checksummed_pipe_fnv : cat BIG | exp-fnvfold
#   fold_ceiling_crc     : exp-crc32cfold < BIG
#   checksummed_pipe_crc : cat BIG | exp-crc32cfold
#   raw_pipe             : cat BIG | cat        (transport copy, NO verification)
# Expected: CRC32C ceiling >> FNV ceiling; under CRC32C the checksummed_pipe is
# limited by the COPY (approaches raw_pipe), so verification is nearly free and the
# residual cost that a zero-copy path removes is the COPY, not the fold -> the
# copy-elimination benefit is fold-independent (the paper's stated claim).
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
BIN="$REPO/target/production"; OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
K="${K_V8:-30}"; STREAM="${STREAM:-268435456}"
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
for b in exp-fnvfold exp-crc32cfold; do [ -x "$BIN/$b" ] || { echo "FATAL: $b missing"; exit 1; }; done
BIG="$TMP/v8big.bin"; head -c "$STREAM" /dev/urandom > "$BIG"; cat "$BIG" >/dev/null
echo "trial,condition,seconds,bytes" > "$OUT/validate_v8_foldfn.csv"
echo "== V8: K=$K interleaved, FNV vs CRC32C fold, stream=$STREAM =="
for ((t=1;t<=K;t++)); do
  a=$(now); "$BIN/exp-fnvfold" < "$BIG" >/dev/null; b=$(now); echo "$t,fold_ceiling_fnv,$(el $a $b),$STREAM" >> "$OUT/validate_v8_foldfn.csv"
  a=$(now); cat "$BIG" | "$BIN/exp-fnvfold" >/dev/null; b=$(now); echo "$t,checksummed_pipe_fnv,$(el $a $b),$STREAM" >> "$OUT/validate_v8_foldfn.csv"
  a=$(now); "$BIN/exp-crc32cfold" < "$BIG" >/dev/null; b=$(now); echo "$t,fold_ceiling_crc,$(el $a $b),$STREAM" >> "$OUT/validate_v8_foldfn.csv"
  a=$(now); cat "$BIG" | "$BIN/exp-crc32cfold" >/dev/null; b=$(now); echo "$t,checksummed_pipe_crc,$(el $a $b),$STREAM" >> "$OUT/validate_v8_foldfn.csv"
  a=$(now); cat "$BIG" | cat >/dev/null; b=$(now); echo "$t,raw_pipe,$(el $a $b),$STREAM" >> "$OUT/validate_v8_foldfn.csv"
done
rm -f "$BIG"; echo "   -> validate_v8_foldfn.csv"
