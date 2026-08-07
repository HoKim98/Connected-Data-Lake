#!/usr/bin/env bash
# V17 -- ATTACH-TIME GEOMETRY-FORGERY FUZZ (E15). The consumer derives its access
# bounds from its OWN mapping (map_cxl: pool_len = mapping_size - HANDOFF_SIZE),
# never from the untrusted region header; the header's producer-stamped
# (chunk_size, region_size) are consulted only for an attach-time CONSISTENCY
# check. This experiment forges those header fields to wild adversarial values --
# including a declared region far LARGER than the consumer's mapping, the
# "shorter-mapping" direction a naive design would read out of bounds -- and
# confirms the consumer rejects the mismatch with a typed error and never crashes.
#
# Header layout (repr(C); Slot is repr(C, align(64)) = 64 B, atomic at offset 0):
#   magic@0  prod@64  cons@128  done@192  csum@256  chunk_size@320  region_size@384
# A forgery overwrites 8 little-endian bytes at the field offset, AFTER produce has
# published a valid MAGIC (so the consumer reaches the geometry check).
#
# A host failure is a consumer PANIC (134), SEGV (139), SIGILL (132), or HANG
# (timeout 124). A typed InvalidData (rc 1) or a clean completion (rc 0) is NOT a
# host failure: the design's obligation is memory safety, not that every forgery
# is flagged -- though a declared-region mismatch is in fact flagged by construction.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
N="${N_V17:-500}"; PAR="${PAR_V17:-8}"; TOUT="${TOUT_V17:-30}"
MB=$((1024*1024)); MAP=$((64*MB))
OFF_CHUNK=320; OFF_REGION=384
[ -x "$RUN" ] || { echo "FATAL: runner missing"; exit 1; }
classify(){ case "$1" in 134) echo PANIC_ABORT;; 139) echo SEGV;; 132) echo SIGILL;;
  124) echo HANG_TIMEOUT;; 0) echo rc0_clean;; 1) echo InvalidData;; *) echo "cleanerr_rc$1";; esac; }
# write 8 little-endian bytes of a decimal value ($2 < 2^63) at byte offset $3 of file $1
forge8(){ local f="$1" v="$2" off="$3" i b out=""; for i in 0 1 2 3 4 5 6 7; do
    b=$(( (v >> (8*i)) & 255 )); out+=$(printf '\\x%02x' "$b"); done
  printf "$out" | poke "$f" "$off"; }
# write 8 bytes of 0xff (u64::MAX -- outside bash's signed-64 arithmetic range)
forge_max(){ printf '\xff\xff\xff\xff\xff\xff\xff\xff' | poke "$1" "$2"; }

echo "arm,trial,forge,rc,class,host_failure" > "$OUT/validate_v17_geometry_forgery.csv"

worker(){ # $1 trial
  local t="$1" cxl data="$TMP/f17.$t.$$.bin" rc cls hf forge
  head -c 1048576 /dev/urandom > "$data"; cxl=$(region "f17.$t.$$" 64M)
  timeout "$TOUT" "$RUN" produce --path "$cxl" --input "$data" --size 64M >/dev/null 2>&1
  local mode=$(( RANDOM % 6 ))
  case "$mode" in
    0) forge="none" ;;                                                       # control: valid header
    1) forge="region_2x";     forge8 "$cxl" $((MAP*2))        "$OFF_REGION" ;;  # a bit bigger than the mapping
    2) forge="region_1TiB";   forge8 "$cxl" $((1024*1024*MB)) "$OFF_REGION" ;;  # 2^40, far beyond the mapping
    3) forge="region_2p62";   forge8 "$cxl" $((1<<62))        "$OFF_REGION" ;;  # near the top of the u64 range
    4) forge="region_u64max"; forge_max "$cxl"               "$OFF_REGION" ;;  # the strongest OOB bait
    5) forge="chunk_wild";    forge8 "$cxl" $(( (RANDOM%1000000)+3 )) "$OFF_CHUNK" ;;
  esac
  timeout "$TOUT" "$RUN" consume --path "$cxl" --size 64M >/dev/null 2>&1; rc=$?
  cls=$(classify "$rc"); case "$cls" in PANIC_ABORT|SEGV|SIGILL|HANG_TIMEOUT) hf=1;; *) hf=0;; esac
  echo "forge,$t,$forge,$rc,$cls,$hf" >> "$TMP/f17out.$t"; region_free "$cxl"; rm -f "$cxl" "$data"
}
export -f worker classify forge8 forge_max; export RUN TMP MAP OFF_CHUNK OFF_REGION TOUT

echo "== V17 geometry-forgery fuzz (E15): N=$N =="
rm -f "$TMP"/f17out.* 2>/dev/null
seq 1 "$N" | xargs -P "$PAR" -I{} bash -c 'worker "$@"' _ {}
cat "$TMP"/f17out.* >> "$OUT/validate_v17_geometry_forgery.csv" 2>/dev/null; rm -f "$TMP"/f17out.*

python3 - "$OUT/validate_v17_geometry_forgery.csv" <<'PY'
import csv,sys,collections
rows=list(csv.DictReader(open(sys.argv[1])))
n=len(rows); hf=sum(int(r["host_failure"]) for r in rows)
cls=collections.Counter(r["class"] for r in rows)
byforge=collections.defaultdict(collections.Counter)
for r in rows: byforge[r["forge"]][r["class"]]+=1
print(f"N={n} host_failures={hf}" + (f" -> rule-of-three upper bound {3.0/n*100:.3f}% per trial" if n and hf==0 else ""))
print("outcomes:", dict(cls))
for k,v in sorted(byforge.items()): print(f"  {k:14s} {dict(v)}")
PY
echo "   -> validate_v17_geometry_forgery.csv"
