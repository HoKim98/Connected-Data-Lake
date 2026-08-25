#!/usr/bin/env bash
# PRACTICAL-UTILITY experiments. The micro-properties (0 copies, fold-bound
# throughput, scaling, safety) are proven elsewhere; here we prove the copy
# elimination delivers a real operational benefit, fairly:
#
#  P-CPU : same useful work = deliver N bytes to a consumer and FNV-checksum
#          them. mmapfold reads the payload IN PLACE (zero-copy delivery, what
#          V1 proved the transport's consumer does); fnvfold read()s it (copy
#          delivery). Both compute the identical checksum. We time CPU at
#          N in {64,128,256,512} MiB and regress CPU ~ N; the SLOPE is CPU per
#          delivered byte, and (fnv_slope - mmap_slope) is the copy cost saved.
#
#  P-BW  : the same two consumers under memory-bandwidth CONTENTION (B
#          background DRAM-streaming hogs pinned to other cores). Copy delivery
#          moves ~3x the DRAM traffic of in-place delivery, so it should
#          degrade more as bandwidth pressure rises. Measures resilience.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
BIN="$REPO/target/release"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$OUT" "$TMP"
now(){ date +%s.%N; }
KCPU="${KCPU:-30}"; KBW="${KBW:-30}"
MMAP="$BIN/exp-mmapfold"; FNV="$BIN/exp-fnvfold"; HOG="$BIN/exp-membw"
echo "== building helpers (bench profile = release + fat LTO, opt-level 3, unstripped) =="
cargo build -p cxl-experiments --profile bench --bin exp-mmapfold --bin exp-fnvfold --bin exp-membw 2>&1 | tail -1
[ -x "$MMAP" ] && [ -x "$FNV" ] && [ -x "$HOG" ] || { echo "FATAL build"; exit 1; }
# fairness gate: identical checksum
D="$TMP/eq.bin"; head -c 33554432 /dev/urandom > "$D"
[ "$("$MMAP" "$D")" = "$("$FNV" < "$D")" ] || { echo "FATAL: mmapfold != fnvfold checksum"; exit 1; }
rm -f "$D"

############################################################################
# P-CPU — CPU per delivered byte (in-place vs copy delivery)
############################################################################
echo "== P-CPU: CPU/byte, N in {64,128,256,512} MiB, K=$KCPU =="
echo "tool,n_bytes,trial,wall_s,user_s,sys_s" > "$OUT/validate_p_cpu.csv"
for MB in 64 128 256 512; do
  N=$((MB*1024*1024)); F="$TMP/p$MB.bin"; head -c "$N" /dev/urandom > "$F"; cat "$F" >/dev/null
  for ((t=1;t<=KCPU;t++)); do
    /usr/bin/time -f '%e %U %S' -o "$TMP/tm" "$MMAP" "$F" >/dev/null
    read e u s < "$TMP/tm"; echo "mmapfold,$N,$t,$e,$u,$s" >> "$OUT/validate_p_cpu.csv"
    /usr/bin/time -f '%e %U %S' -o "$TMP/tm" bash -c "\"$FNV\" < \"$F\"" >/dev/null
    read e u s < "$TMP/tm"; echo "fnvfold,$N,$t,$e,$u,$s" >> "$OUT/validate_p_cpu.csv"
  done
  rm -f "$F"; echo "   N=${MB}MiB done"
done

############################################################################
# P-BW — throughput under memory-bandwidth contention
############################################################################
echo "== P-BW: contention, bg_hogs in {0,8,16,24}, K=$KBW, 256 MiB =="
echo "tool,bg_hogs,trial,wall_s,bytes" > "$OUT/validate_p_bw.csv"
N=$((256*1024*1024)); F="$TMP/bw.bin"; head -c "$N" /dev/urandom > "$F"; cat "$F" >/dev/null
MEASURE_CPU=47   # a core never used by the hogs (host has 48)
for B in 0 8 16 24; do
  declare -a HP=()
  if [ "$B" -gt 0 ]; then
    for ((h=0;h<B;h++)); do taskset -c "$h" "$HOG" & HP+=($!); done
    sleep 1.0   # let hogs reach steady-state DRAM streaming
  fi
  for ((t=1;t<=KBW;t++)); do
    a=$(now); taskset -c "$MEASURE_CPU" "$MMAP" "$F" >/dev/null; b=$(now)
    echo "mmapfold,$B,$t,$(awk -v a=$a -v b=$b 'BEGIN{printf "%.6f",b-a}'),$N" >> "$OUT/validate_p_bw.csv"
    a=$(now); taskset -c "$MEASURE_CPU" bash -c "\"$FNV\" < \"$F\"" >/dev/null; b=$(now)
    echo "fnvfold,$B,$t,$(awk -v a=$a -v b=$b 'BEGIN{printf "%.6f",b-a}'),$N" >> "$OUT/validate_p_bw.csv"
  done
  for p in "${HP[@]:-}"; do [ -n "${p:-}" ] && kill -9 "$p" 2>/dev/null; done
  unset HP; wait 2>/dev/null
  echo "   bg_hogs=$B done"
done
rm -rf "$TMP"
echo "== practicality experiments complete =="