#!/usr/bin/env bash
# V10 — latency-stress proxy for CXL device memory WITHOUT real silicon: place
# the shared region (the CXL analog) on a REMOTE NUMA socket (distance 20 vs 10,
# ~2x DRAM latency) while pinning the producer+consumer to the LOCAL socket, so
# every slot access crosses the inter-socket interconnect. Compare local vs
# remote for zero-copy, fold-ceiling, and verifying copy-pipe. Probes whether the
# fold-bound reading and the ~6% deficit survive added shared-medium latency
# (E10 real CXL fabric ordering stays out of scope; this is a latency proxy only).
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"; BIN="$REPO/target/production"
OUT="$REPO/target/experiments/raw"; TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V10:-30}"; STREAM="${STREAM:-268435456}"; REGION="${REGION:-16M}"; CPUNODE="${CPUNODE:-0}"
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
command -v numactl >/dev/null || { echo "FATAL: numactl 필요"; exit 1; }
echo "membind,condition,trial,seconds,bytes,ok" > "$OUT/validate_v10_numa_latency.csv"
for MB in 0 1; do  # 0 = local (same socket as CPUs), 1 = remote
  NC="numactl --cpunodebind=$CPUNODE --membind=$MB"
  BIG="$TMP/v10.$MB.bin"; $NC dd if=/dev/urandom of="$BIG" bs=1M count=$((STREAM/1048576)) status=none; $NC cat "$BIG" >/dev/null
  for ((t=1;t<=K;t++)); do
    # zerocopy: region on node MB, CPUs on CPUNODE
    C=$(region "v10.$$" "$REGION")
    a=$(now); $NC "$RUN" produce --path "$C" --input "$BIG" --size "$REGION" >/dev/null 2>&1 & P=$!
    $NC "$RUN" consume --path "$C" --size "$REGION" >/dev/null 2>&1; cr=$?; wait $P; pr=$?; b=$(now)
    ok=$([ "$pr" = 0 ] && [ "$cr" = 0 ] && echo 1 || echo 0)
    echo "$MB,zerocopy,$t,$(el $a $b),$STREAM,$ok" >> "$OUT/validate_v10_numa_latency.csv"; rm -f "$C"
    # fold_ceiling
    a=$(now); $NC "$BIN/exp-fnvfold" < "$BIG" >/dev/null; b=$(now); echo "$MB,fold_ceiling,$t,$(el $a $b),$STREAM,1" >> "$OUT/validate_v10_numa_latency.csv"
    # checksummed_pipe
    a=$(now); $NC bash -c "cat '$BIG' | '$BIN/exp-fnvfold' >/dev/null"; b=$(now); echo "$MB,checksummed_pipe,$t,$(el $a $b),$STREAM,1" >> "$OUT/validate_v10_numa_latency.csv"
  done
  rm -f "$BIG"
done
echo "   -> validate_v10_numa_latency.csv"
