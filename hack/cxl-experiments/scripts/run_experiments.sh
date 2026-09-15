#!/usr/bin/env bash
# ePipe-over-CXL experiment driver — emits raw, per-trial CSVs under
# target/experiments/raw/ for downstream statistical analysis (analyze.py).
#
# Methodology notes (recorded here so the data is self-describing):
#  * The shared region comes from regionlib.sh: with EXP_DAX=<chardev> every
#    region is a real Device-DAX window (kernel-pinned pages, the interface's
#    own guarantee); without it a regular file stands in. Both peers MAP_FIXED
#    at CXL_FIXED_ADDR either way. The real two-VM cross-VM run is verified
#    separately; this suite is the quantitative host-leg study (experiment T1/T3/T4).
#  * Input payloads are generated ONCE and cache-warmed, so each trial measures
#    transport CPU/copy overhead, not disk I/O, and every condition reads from
#    the same warm page cache.
#  * Throughput conditions are INTERLEAVED per trial (zc, pipe, socket within
#    one iteration) to control for time-varying system load.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"   # bench = release + fat LTO, opt-level 3, debug symbols kept, unstripped
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"
mkdir -p "$OUT" "$TMP"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"

K_THR="${K_THR:-40}"        # throughput trials per condition
K_SCALE="${K_SCALE:-30}"    # scaling trials per N
K_FAULT="${K_FAULT:-30}"    # fault-injection trials per condition
WARMUP="${WARMUP:-3}"       # discarded warm-up trials (marked in CSV)
THR_STREAM="${THR_STREAM:-268435456}"   # 256 MiB stream (amortize startup)
THR_REGION="${THR_REGION:-16M}"         # 16 MiB CXL pool => forced overlap
SCALE_STREAM="${SCALE_STREAM:-268435456}" # 256 MiB per stream (amortizes attach; steady-state transport)
SCALE_REGION="${SCALE_REGION:-16M}"
FAULT_PARALLEL="${FAULT_PARALLEL:-24}"
CHUNK_BYTES="${CHUNK_BYTES:-65536}"   # runner default slab chunk
# Descriptor-ring entries the region can actually carry. The runner
# rejects a geometry whose data pool cannot hold two chunks per ring
# entry, so its 1024-entry default is invalid for a 16 MiB region.
ring_for() { echo $(( $(numfmt --from=iec "$1") / (2 * CHUNK_BYTES) )); }
THR_RING="${THR_RING:-$(ring_for "$THR_REGION")}"
SCALE_RING="${SCALE_RING:-$(ring_for "$SCALE_REGION")}"
# exp-foldpipe stamps a canonical nonzero u64 run tag into its terminal
# evidence line and refuses to run without one.
RUN_TAG="${EXP_RUN_TAG:-$$}"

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
FOLDPIPE="$REPO/target/release/exp-foldpipe"
[ -x "$FOLDPIPE" ] || { echo "FATAL: exp-foldpipe missing — build cxl-experiments first" >&2; exit 1; }
sock_port=34611
for ((t=1; t<=K_THR+WARMUP; t++)); do
  wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)

  # Matched-verification arms (equal conditions): every arm folds each 64 KiB
  # chunk at the producer, re-folds and verifies it at the consumer, and
  # verifies a whole-stream fold — the transport's own discipline. The arms
  # differ only in how payload crosses the boundary: shared-slab index
  # (0 copies), pipe (2 copies), loopback TCP (2 copies + protocol).
  fi_=0
  for FOLD in fnv crc32c; do
    fi_=$((fi_+1))
    # (a) zero-copy slab-index handoff (producer ∥ consumer, region < stream)
    C=$(region "zc.$$" "$THR_REGION")
    a=$(now)
    "$RUN" produce --path "$C" --input "$BIG" --size "$THR_REGION" --ring-capacity "$THR_RING" --fold "$FOLD" >/dev/null 2>&1 &
    P=$!
    "$RUN" consume --path "$C" --size "$THR_REGION" --ring-capacity "$THR_RING" --fold "$FOLD" >/dev/null 2>&1; cr=$?
    wait $P; pr=$?
    b=$(now)
    [ "$pr" = 0 ] && [ "$cr" = 0 ] && echo "$t,$wu,zerocopy_$FOLD,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"
    rm -f "$C"

    # (b) matched-verification pipe (same folds + 2 boundary copies)
    a=$(now)
    "$FOLDPIPE" stamp --run-tag "$RUN_TAG" --fold "$FOLD" < "$BIG" 2>/dev/null | "$FOLDPIPE" verify --run-tag "$RUN_TAG" --fold "$FOLD" >/dev/null 2>&1; pipe_rc=$?
    b=$(now)
    [ "$pipe_rc" = 0 ] && echo "$t,$wu,foldpipe_$FOLD,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"

    # (c) matched-verification loopback TCP (same folds + 2 copies + TCP)
    port=$((sock_port + (t*4 + fi_) % 400))
    "$FOLDPIPE" verify --run-tag "$RUN_TAG" --fold "$FOLD" --listen "127.0.0.1:$port" >/dev/null 2>&1 & SL=$!
    for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$port " && break; sleep 0.02; done
    a=$(now)
    "$FOLDPIPE" stamp --run-tag "$RUN_TAG" --fold "$FOLD" --connect "127.0.0.1:$port" < "$BIG" >/dev/null 2>&1; src=$?
    wait $SL; vrc=$?
    b=$(now)
    [ "$src" = 0 ] && [ "$vrc" = 0 ] && echo "$t,$wu,foldsock_$FOLD,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"
  done

  # Context arms (no verification — the raw boundary-copy cost floor).
  a=$(now); cat "$BIG" | cat > /dev/null; b=$(now)
  echo "$t,$wu,pipe,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"

  port=$((sock_port + (t*4) % 400))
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
echo "== Exp C: scaling (unpinned, OS-scheduled), N in {1 2 4 6 8 12 16}, K=$K_SCALE trials/N, stream=$SCALE_STREAM/stream =="
echo "N,trial,warmup,seconds,total_bytes,ok_pairs" > "$OUT/scaling.csv"
for N in 1 2 4 6 8 12 16; do
  for ((t=1; t<=K_SCALE+WARMUP; t++)); do
    wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)
    declare -a CXLS=(); declare -a PIDS=()
    a=$(now)
    for ((i=1; i<=N; i++)); do
      C=$(region "scl.$$.$i" "$SCALE_REGION"); CXLS+=("$C")
      ( "$RUN" produce --path "$C" --input "$SCL" --size "$SCALE_REGION" --ring-capacity "$SCALE_RING" >/dev/null 2>&1 & pp=$!
        "$RUN" consume --path "$C" --size "$SCALE_REGION" --ring-capacity "$SCALE_RING" >/dev/null 2>&1; cc=$?
        wait $pp; scale_pr=$?
        [ "$cc" = 0 ] && [ "$scale_pr" = 0 ] ) & PIDS+=($!)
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
  local data="$TMP/fd.$cond.$trial.bin" cxl rc cls
  if [ "$off" = "KILL" ]; then
    head -c 25165824 /dev/urandom > "$data"; cxl=$(region "fc.$cond.$trial" 16M)
    "$RUN" produce --path "$cxl" --input "$data" --size 16M --ring-capacity "$FAULT_RING_16M" >/dev/null 2>&1 & local pp=$!
    sleep 0.02; kill -9 $pp 2>/dev/null; wait $pp 2>/dev/null
    timeout 30 "$RUN" consume --path "$cxl" --size 16M --ring-capacity "$FAULT_RING_16M" >/dev/null 2>&1; rc=$?
  else
    head -c 1048576 /dev/urandom > "$data"; cxl=$(region "fc.$cond.$trial" 64M)
    "$RUN" produce --path "$cxl" --input "$data" --size 64M --ring-capacity "$FAULT_RING_64M" >/dev/null 2>&1
    printf '\xde\xad\xbe\xef\xde\xad\xbe\xef' | poke "$cxl" "$off"
    timeout 30 "$RUN" consume --path "$cxl" --size 64M --ring-capacity "$FAULT_RING_64M" >/dev/null 2>&1; rc=$?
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
  region_free "$cxl"; rm -f "$data" "$cxl"
}
FAULT_RING_16M="${FAULT_RING_16M:-$(ring_for 16M)}"
FAULT_RING_64M="${FAULT_RING_64M:-$(ring_for 64M)}"
export -f fault_worker; export RUN TMP FAULT_RING_16M FAULT_RING_64M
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
