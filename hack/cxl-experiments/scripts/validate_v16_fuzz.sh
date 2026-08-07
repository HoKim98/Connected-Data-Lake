#!/usr/bin/env bash
# V16 — LARGE-SCALE RANDOMIZED ADVERSARIAL FAULT FUZZ. The hand-chosen 7x30
# sweep bounds each condition's failure probability only loosely (~1% by the
# rule of three). This replaces coverage-by-example with a population sample:
# random offsets across the WHOLE region, random widths, random bytes, and a
# live-race arm in which a background corruptor hammers random offsets WHILE the
# consumer reads in place. Memory safety is by construction, so the expected
# host-failure count is zero; N trials with zero failures give a rule-of-three
# upper bound of 3/N on the per-trial host-failure probability.
#
#   arm A (static)  : produce full stream -> inject 1..8 random corruptions -> consume
#   arm B (live)    : produce || consume (256 MiB / 16 MiB pool, overlap), with a
#                     background writer corrupting random offsets throughout the run
#
# A host failure is a consumer PANIC (SIGABRT 134), SEGV (139), SIGILL (132), or
# a HANG (timeout 124). A typed integrity error (rc 1) or a clean completion is
# NOT a host failure: the design's obligation is memory safety, not detection.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
NA="${NA_V16:-3000}"; NB="${NB_V16:-500}"; PAR="${PAR_V16:-8}"
REGION_A=$((64*1024*1024)); REGION_B=$((64*1024*1024))
# Per-process wall-clock cap. EVERY runner invocation (producer AND consumer) is
# wrapped in it, so a peer livelocked by corruption of the ring-control bytes it
# reads cannot wedge a trial indefinitely (see live_worker). ARM selects which
# arm(s) to run; APPEND keeps an existing CSV (for re-running one arm).
TOUT="${TOUT_V16:-30}"; ARM="${V16_ARM:-both}"; APPEND="${V16_APPEND:-0}"
[ -x "$RUN" ] || { echo "FATAL: runner missing"; exit 1; }
# uniform-ish random in [0,$1)
rnd(){ echo $(( (RANDOM*32768 + RANDOM) % $1 )); }
classify(){ case "$1" in 134) echo PANIC_ABORT;; 139) echo SEGV;; 132) echo SIGILL;;
  124) echo HANG_TIMEOUT;; 0) echo rc0_clean;; 1) echo InvalidData;; *) echo "cleanerr_rc$1";; esac; }

[ "$APPEND" = "1" ] && [ -s "$OUT/validate_v16_fuzz.csv" ] || \
  echo "arm,trial,rc,class,host_failure" > "$OUT/validate_v16_fuzz.csv"

static_worker(){ # $1 trial
  local t="$1" cxl data="$TMP/f16a.$t.$$.bin" rc cls hf
  head -c 1048576 /dev/urandom > "$data"; cxl=$(region "f16a.$t.$$" 64M)
  timeout "$TOUT" "$RUN" produce --path "$cxl" --input "$data" --size 64M >/dev/null 2>&1
  local k=$(( (RANDOM % 8) + 1 )) i off w
  for ((i=0;i<k;i++)); do
    off=$(( (RANDOM*32768 + RANDOM) % REGION_A )); w=$(( (RANDOM % 64) + 1 ))
    head -c "$w" /dev/urandom | poke "$cxl" "$off"
  done
  timeout "$TOUT" "$RUN" consume --path "$cxl" --size 64M >/dev/null 2>&1; rc=$?
  cls=$(classify "$rc"); case "$cls" in PANIC_ABORT|SEGV|SIGILL|HANG_TIMEOUT) hf=1;; *) hf=0;; esac
  echo "static,$t,$rc,$cls,$hf" >> "$TMP/f16out.static.$t"; region_free "$cxl"; rm -f "$cxl" "$data"
}
live_worker(){ # $1 trial — live race: corruptor hammers while consumer reads in place
  local t="$1" cxl data="$TMP/f16b.$t.$$.bin" rc cls hf
  # Force genuine overlap: a 64 MiB stream through a 16 MiB pool makes the producer
  # block on the full ring and resume as the consumer drains, so both sides stay
  # live for the whole transfer and the consumer reads in place throughout.
  head -c $((64*1024*1024)) /dev/urandom > "$data"; cxl=$(region "f16b.$t.$$" 64M)
  # BOTH sides wrapped in timeout: corrupting the ring-control bytes can livelock
  # the (trusted) producer, so an un-timed produce would wedge the trial forever.
  # The consumer's outcome is what the memory-safety claim is scored on.
  timeout "$TOUT" "$RUN" consume --path "$cxl" --size 64M >/dev/null 2>&1 & local cpid=$!
  timeout "$TOUT" "$RUN" produce --path "$cxl" --input "$data" --size 64M >/dev/null 2>&1 & local ppid=$!
  # background corruptor: random offsets in the 16 MiB pool, random bytes, WHILE THE
  # CONSUMER READS (tied to the consumer, not the producer, so it races the in-place
  # read for its full duration); a hard iteration cap prevents any unbounded spin.
  ( local off w i=0; while kill -0 "$cpid" 2>/dev/null && [ "$i" -lt 200000 ]; do
      off=$(( (RANDOM*32768 + RANDOM) % (16*1024*1024) )); w=$(( (RANDOM % 32) + 1 ))
      head -c "$w" /dev/urandom | poke "$cxl" "$off"
      i=$((i+1))
    done ) & local xpid=$!
  wait "$ppid" 2>/dev/null
  wait "$cpid" 2>/dev/null; rc=$?
  kill "$xpid" 2>/dev/null; wait "$xpid" 2>/dev/null
  cls=$(classify "$rc"); case "$cls" in PANIC_ABORT|SEGV|SIGILL|HANG_TIMEOUT) hf=1;; *) hf=0;; esac
  echo "live,$t,$rc,$cls,$hf" >> "$TMP/f16out.live.$t"; region_free "$cxl"; rm -f "$cxl" "$data"
}
export -f static_worker live_worker classify; export RUN TMP REGION_A TOUT

if [ "$ARM" = "both" ] || [ "$ARM" = "static" ]; then
  echo "== V16 arm A (static random fuzz): N=$NA =="
  rm -f "$TMP"/f16out.static.* 2>/dev/null
  seq 1 "$NA" | xargs -P "$PAR" -I{} bash -c 'static_worker "$@"' _ {}
  cat "$TMP"/f16out.static.* >> "$OUT/validate_v16_fuzz.csv" 2>/dev/null; rm -f "$TMP"/f16out.static.*
fi

if [ "$ARM" = "both" ] || [ "$ARM" = "live" ]; then
  echo "== V16 arm B (live-race fuzz): N=$NB =="
  rm -f "$TMP"/f16out.live.* 2>/dev/null
  seq 1 "$NB" | xargs -P "$((PAR/2>0?PAR/2:1))" -I{} bash -c 'live_worker "$@"' _ {}
  cat "$TMP"/f16out.live.* >> "$OUT/validate_v16_fuzz.csv" 2>/dev/null; rm -f "$TMP"/f16out.live.*
fi

python3 - "$OUT/validate_v16_fuzz.csv" <<'PY'
import csv,sys,collections
rows=list(csv.DictReader(open(sys.argv[1])))
for arm in ("static","live"):
    a=[r for r in rows if r["arm"]==arm]; n=len(a)
    hf=sum(int(r["host_failure"]) for r in a)
    cls=collections.Counter(r["class"] for r in a)
    bound=3.0/n*100 if n and hf==0 else None
    print(f"arm {arm}: N={n} host_failures={hf}" + (f" -> rule-of-three upper bound {bound:.3f}% per trial" if bound is not None else ""))
    print("   outcomes:", dict(cls))
PY
echo "   -> validate_v16_fuzz.csv"
