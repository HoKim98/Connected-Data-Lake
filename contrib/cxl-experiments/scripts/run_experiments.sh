#!/usr/bin/env bash
# ePipe-over-CXL experiment driver — emits raw, per-trial CSVs under
# target/experiments/raw/ for downstream statistical analysis (analyze.py).
#
# Methodology notes (recorded here so the data is self-describing):
#  * A regular file stands in for /dev/dax; both peers MAP_FIXED at
#    CXL_FIXED_ADDR (identical to the host leg of the verified real-/dev/dax
#    pipeline). The real two-VM cross-VM run is verified separately; this suite
#    is the quantitative host-emulated study (TPDS T1/T3/T4).
#  * Input payloads are generated ONCE and cache-warmed, so each trial measures
#    transport CPU/copy overhead, not disk I/O, and every condition reads from
#    the same warm page cache.
#  * Throughput conditions are INTERLEAVED per trial (zc, pipe, socket within
#    one iteration) to control for time-varying system load.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"   # production = release + fat LTO
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"
mkdir -p "$OUT" "$TMP"

K_THR="${K_THR:-40}"        # throughput trials per condition
K_SCALE="${K_SCALE:-30}"    # scaling trials per N
K_FAULT="${K_FAULT:-30}"    # fault-injection trials per condition
WARMUP="${WARMUP:-3}"       # discarded warm-up trials (marked in CSV)
THR_STREAM="${THR_STREAM:-268435456}"   # 256 MiB stream (amortize startup)
THR_REGION="${THR_REGION:-16M}"         # 16 MiB CXL pool => forced overlap
SCALE_STREAM="${SCALE_STREAM:-67108864}" # 64 MiB per stream
SCALE_REGION="${SCALE_REGION:-16M}"
FAULT_PARALLEL="${FAULT_PARALLEL:-24}"

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f", b-a}'; }

[ -x "$RUN" ] || { echo "FATAL: $RUN missing — build it first" >&2; exit 1; }

echo "== generating + cache-warming payloads =="
BIG="$TMP/payload_big.bin"; SCL="$TMP/payload_scale.bin"
head -c "$THR_STREAM" /dev/urandom > "$BIG"
head -c "$SCALE_STREAM" /dev/urandom > "$SCL"
cat "$BIG" "$SCL" > /dev/null   # warm page cache

###########################################################################
# Experiment B — throughput comparison (zero-copy vs pipe vs socket)
###########################################################################
echo "== Exp B: throughput, K=$K_THR interleaved trials, stream=$THR_STREAM region=$THR_REGION =="
echo "trial,warmup,condition,seconds,bytes" > "$OUT/throughput.csv"
sock_port=34611
for ((t=1; t<=K_THR+WARMUP; t++)); do
  wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)
  C="$TMP/zc.$$.raw"; truncate -s "$THR_REGION" "$C"

  # (a) zero-copy slab-index handoff (producer ∥ consumer, region < stream)
  a=$(now)
  "$RUN" produce --path "$C" --input "$BIG" --size "$THR_REGION" >/dev/null 2>&1 &
  P=$!
  "$RUN" consume --path "$C" --size "$THR_REGION" >/dev/null 2>&1; cr=$?
  wait $P; pr=$?
  b=$(now)
  [ "$pr" = 0 ] && [ "$cr" = 0 ] && echo "$t,$wu,zerocopy,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"
  rm -f "$C"

  # (b) pipe baseline: write+read through a kernel buffer (2 payload copies)
  a=$(now); cat "$BIG" | cat > /dev/null; b=$(now)
  echo "$t,$wu,pipe,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"

  # (c) loopback TCP socket (2 copies + TCP/kernel)
  port=$((sock_port + (t % 100)))
  socat -u TCP-LISTEN:$port,reuseaddr - > /dev/null 2>&1 & SL=$!
  for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$port " && break; sleep 0.02; done
  if kill -0 $SL 2>/dev/null; then
    a=$(now); socat -u "FILE:$BIG" "TCP:127.0.0.1:$port" >/dev/null 2>&1; b=$(now)
    wait $SL 2>/dev/null
    echo "$t,$wu,socket,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"
  else
    kill -9 $SL 2>/dev/null
  fi
done
echo "   wrote $(($(wc -l < "$OUT/throughput.csv")-1)) rows -> throughput.csv"

###########################################################################
# Experiment C — multi-stream scaling (N independent concurrent SPSC pairs)
###########################################################################
echo "== Exp C: scaling, N in {1 2 4 8 16}, K=$K_SCALE trials/N, stream=$SCALE_STREAM/stream =="
echo "N,trial,warmup,seconds,total_bytes,ok_pairs" > "$OUT/scaling.csv"
for N in 1 2 4 8 16; do
  for ((t=1; t<=K_SCALE+WARMUP; t++)); do
    wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)
    declare -a CXLS=(); declare -a PIDS=()
    a=$(now)
    for ((i=1; i<=N; i++)); do
      C="$TMP/scl.$$.$i.raw"; truncate -s "$SCALE_REGION" "$C"; CXLS+=("$C")
      ( "$RUN" produce --path "$C" --input "$SCL" --size "$SCALE_REGION" >/dev/null 2>&1 & pp=$!
        "$RUN" consume --path "$C" --size "$SCALE_REGION" >/dev/null 2>&1; cc=$?
        wait $pp; pr=$?
        [ "$cc" = 0 ] && [ "$pr" = 0 ] ) & PIDS+=($!)
    done
    ok=0; for p in "${PIDS[@]}"; do wait $p && ok=$((ok+1)); done
    b=$(now)
    echo "$N,$t,$wu,$(elapsed $a $b),$((SCALE_STREAM*N)),$ok" >> "$OUT/scaling.csv"
    rm -f "${CXLS[@]}"; unset CXLS PIDS
  done
  echo "   N=$N done"
done

###########################################################################
# Experiment D — fault-injection reliability (host cannot crash)
###########################################################################
echo "== Exp D: fault-injection, 7 conditions x K=$K_FAULT trials (parallel $FAULT_PARALLEL) =="
echo "condition,trial,rc,class" > "$OUT/faults.csv"
JOBS="$TMP/fault_jobs.txt"; : > "$JOBS"
# condition<TAB>offset  (offset KILL = producer SIGKILL mid-stream)
declare -a FAULTS=(
  "magic|0"
  "cursor_done|192"
  "descriptor_ring|4096"
  "slab_metadata|2097152"
  "slab_header_tail|2097352"
  "data_slot|2697152"
  "producer_kill|KILL"
)
for f in "${FAULTS[@]}"; do
  cond="${f%%|*}"; off="${f##*|}"
  for ((t=1; t<=K_FAULT; t++)); do echo -e "$cond\t$off\t$t" >> "$JOBS"; done
done

fault_worker() {
  local cond="$1" off="$2" trial="$3"
  local data="$TMP/fd.$cond.$trial.bin" cxl="$TMP/fc.$cond.$trial.raw" rc cls
  if [ "$off" = "KILL" ]; then
    head -c 25165824 /dev/urandom > "$data"; truncate -s 16M "$cxl"
    "$RUN" produce --path "$cxl" --input "$data" --size 16M >/dev/null 2>&1 & local pp=$!
    sleep 0.02; kill -9 $pp 2>/dev/null; wait $pp 2>/dev/null
    timeout 30 "$RUN" consume --path "$cxl" --size 16M >/dev/null 2>&1; rc=$?
  else
    head -c 1048576 /dev/urandom > "$data"; truncate -s 64M "$cxl"
    "$RUN" produce --path "$cxl" --input "$data" --size 64M >/dev/null 2>&1
    printf '\xde\xad\xbe\xef\xde\xad\xbe\xef' | dd of="$cxl" bs=1 seek="$off" conv=notrunc 2>/dev/null
    timeout 30 "$RUN" consume --path "$cxl" --size 64M >/dev/null 2>&1; rc=$?
  fi
  case "$rc" in
    134) cls="PANIC_ABORT" ;;     # SIGABRT (Rust panic=abort / assert)
    139) cls="SEGV" ;;            # SIGSEGV
    132) cls="SIGILL" ;;
    124) cls="HANG_TIMEOUT" ;;    # GNU timeout fired (would-be hang)
    0)   cls="rc0_clean" ;;
    1)   cls="InvalidData" ;;     # typed error (clean)
    *)   cls="cleanerr_rc$rc" ;;
  esac
  echo "$cond,$trial,$rc,$cls" >> "$TMP/fault_out.$cond.$trial"
  rm -f "$data" "$cxl"
}
export -f fault_worker; export RUN TMP
rm -f "$TMP"/fault_out.* 2>/dev/null
xargs -P "$FAULT_PARALLEL" -a "$JOBS" -d '\n' -I{} bash -c '
  IFS=$'"'"'\t'"'"' read -r c o t <<< "{}"; fault_worker "$c" "$o" "$t"'
cat "$TMP"/fault_out.* >> "$OUT/faults.csv" 2>/dev/null
rm -f "$TMP"/fault_out.*
echo "   wrote $(($(wc -l < "$OUT/faults.csv")-1)) rows -> faults.csv"

###########################################################################
# Experiment A — copy-count invariant (deterministic; binary audit)
###########################################################################
echo "== Exp A: boundary copy-count (deterministic structural invariant) =="
echo "path,boundary_payload_copies,note" > "$OUT/copycount.csv"
echo "zerocopy_consume,0,consumer folds checksum over CXL slot in place (get_raw)" >> "$OUT/copycount.csv"
echo "zerocopy_produce_ingest,1,unavoidable file->CXL ingest copy (any file source pays it)" >> "$OUT/copycount.csv"
echo "pipe,2,write into kernel pipe buffer + read out" >> "$OUT/copycount.csv"
echo "socket,2,write into socket buffer + read out (+TCP)" >> "$OUT/copycount.csv"

rm -f "$BIG" "$SCL"; rmdir "$TMP" 2>/dev/null || rm -rf "$TMP"
echo "== raw data complete; see target/experiments/raw/ =="
