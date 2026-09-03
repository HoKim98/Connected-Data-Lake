#!/usr/bin/env bash
# V21 — the matched-verification throughput session with FOUR arms, so the
# streaming comparison itself decomposes the two costs the baselines bundle:
#
#   zerocopy_*   : in-place slab-index handoff   (0 copies, 0 crossings/chunk)
#   foldwindow_* : shared-window staging stream  (2 copies, 0 crossings/chunk)
#   foldpipe_*   : matched-verification pipe     (2 copies + kernel crossings)
#   foldsock_*   : matched-verification loopback TCP (2 copies + crossings + protocol)
#
# Every arm pays the same discipline — each 64 KiB chunk folded into a running
# whole-stream checksum at the producer, re-folded and verified at the
# consumer — so, within one interleaved session, foldwindow-zerocopy isolates
# the staging-copy share and foldpipe-foldwindow isolates the kernel-crossing
# share, at streaming granularity. Writes target/experiments/raw/throughput.csv
# (the E8 session file; all four arms interleave per trial).
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"
BIN="$REPO/target/release"; OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K_THR="${K_THR:-40}"; WARMUP="${WARMUP:-3}"
THR_STREAM="${THR_STREAM:-268435456}"   # 256 MiB stream
THR_REGION="${THR_REGION:-16M}"         # 16 MiB pool => forced overlap
CHUNK=65536
WSLOTS=$(( $(numfmt --from=iec "$THR_REGION") / CHUNK ))  # window sized to the pool
now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f", b-a}'; }
for b in "$RUN" "$BIN/exp-foldpipe" "$BIN/exp-foldwindow"; do
  [ -x "$b" ] || { echo "FATAL: $b missing" >&2; exit 1; }
done

BIG="$TMP/v21_payload.bin"; head -c "$THR_STREAM" /dev/urandom > "$BIG"; cat "$BIG" >/dev/null
echo "trial,warmup,condition,seconds,bytes" > "$OUT/throughput.csv"
echo "== V21: 4-arm matched-verification throughput, K=$K_THR (+$WARMUP warmup), stream=$THR_STREAM region=$THR_REGION window_slots=$WSLOTS =="
sock_port=34611
for ((t=1; t<=K_THR+WARMUP; t++)); do
  wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)
  fi_=0
  for FOLD in fnv crc32c; do
    fi_=$((fi_+1))
    # (a) zero-copy slab-index handoff (producer ∥ consumer, region < stream)
    C=$(region "zc.$$" "$THR_REGION")
    a=$(now)
    "$RUN" produce --path "$C" --input "$BIG" --size "$THR_REGION" --fold "$FOLD" >/dev/null 2>&1 & P=$!
    "$RUN" consume --path "$C" --size "$THR_REGION" --fold "$FOLD" >/dev/null 2>&1; cr=$?
    wait $P; pr=$?
    b=$(now)
    [ "$pr" = 0 ] && [ "$cr" = 0 ] && echo "$t,$wu,zerocopy_$FOLD,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"
    rm -f "$C"

    # (b) shared-window staging stream (2 staging copies, no kernel crossing per chunk)
    a=$(now)
    "$BIN/exp-foldwindow" --fold "$FOLD" --chunk-size "$CHUNK" --window-slots "$WSLOTS" < "$BIG"; win_rc=$?
    b=$(now)
    [ "$win_rc" = 0 ] && echo "$t,$wu,foldwindow_$FOLD,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"

    # (c) matched-verification pipe (same folds + 2 boundary copies + crossings)
    a=$(now)
    "$BIN/exp-foldpipe" stamp --fold "$FOLD" < "$BIG" | "$BIN/exp-foldpipe" verify --fold "$FOLD"; pipe_rc=$?
    b=$(now)
    [ "$pipe_rc" = 0 ] && echo "$t,$wu,foldpipe_$FOLD,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"

    # (d) matched-verification loopback TCP (same folds + 2 copies + TCP)
    port=$((sock_port + (t*4 + fi_) % 400))
    "$BIN/exp-foldpipe" verify --fold "$FOLD" --listen "127.0.0.1:$port" & SL=$!
    for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$port " && break; sleep 0.02; done
    a=$(now)
    "$BIN/exp-foldpipe" stamp --fold "$FOLD" --connect "127.0.0.1:$port" < "$BIG"; src=$?
    wait $SL; vrc=$?
    b=$(now)
    [ "$src" = 0 ] && [ "$vrc" = 0 ] && echo "$t,$wu,foldsock_$FOLD,$(elapsed $a $b),$THR_STREAM" >> "$OUT/throughput.csv"
  done
  [ $((t % 10)) -eq 0 ] && echo "   trial $t/$((K_THR+WARMUP)) done"
done

python3 - "$OUT/throughput.csv" <<'PYEOF'
import csv, statistics, math, sys
rows=[r for r in csv.DictReader(open(sys.argv[1])) if r["warmup"]=="0"]
by={}
for r in rows:
    by.setdefault(r["condition"],[]).append(float(r["bytes"])/float(r["seconds"])/2**20)
def s(c):
    v=by[c]; n=len(v); m=statistics.mean(v); e=2.023*statistics.stdev(v)/math.sqrt(n)
    return f"{m:.1f} [{m-e:.1f}, {m+e:.1f}] (n={n})"
for fold in ("fnv","crc32c"):
    print(f"-- {fold} --")
    for arm in ("zerocopy","foldwindow","foldpipe","foldsock"):
        c=f"{arm}_{fold}"
        if c in by: print(f"  {c}: {s(c)}")
PYEOF
