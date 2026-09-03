#!/usr/bin/env bash
# V22 — the multi-stream scaling sweep under the HARDWARE CRC32C fold, so the
# scaling characterization is reported at both integrity folds: the byte-wise
# sweep (E12, scaling.csv / validate_v7_pinned_scaling.csv) is compute-bound
# per stream near the fold rate, while this sweep runs each stream about five
# times faster, exposing whatever binds next (memory node bandwidth, ring
# coordination, placement). Same geometry, same trial discipline, same runner
# defaults except --fold crc32c; both the scheduler-placed (unpinned) sweep
# and the one-worker-per-physical-core pinned control are measured.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V22:-30}"; WARMUP="${WARMUP:-3}"
SS="${SS_V22:-268435456}"       # 256 MiB per stream
REGION="${REGION_V22:-16M}"
FOLD=crc32c
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
[ -x "$RUN" ] || { echo "FATAL: runner missing" >&2; exit 1; }

SCL="$TMP/v22in"; head -c "$SS" /dev/urandom > "$SCL"; cat "$SCL" >/dev/null

# --- unpinned, scheduler-placed sweep --------------------------------------
echo "N,trial,warmup,seconds,total_bytes,ok_pairs" > "$OUT/scaling_crc32c.csv"
echo "== V22a: unpinned scaling under $FOLD, N in {1 2 4 6 8 12 16}, K=$K (+$WARMUP) =="
for N in 1 2 4 6 8 12 16; do
  for ((t=1;t<=K+WARMUP;t++)); do
    wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)
    declare -a C=() P=()
    a=$(now)
    for ((i=0;i<N;i++)); do
      c=$(region "v22u.$$.$i" "$REGION"); C+=("$c")
      ( "$RUN" produce --path "$c" --input "$SCL" --size "$REGION" --fold "$FOLD" >/dev/null 2>&1 & pp=$!
        "$RUN" consume --path "$c" --size "$REGION" --fold "$FOLD" >/dev/null 2>&1; unpinned_cc=$?
        wait $pp; unpinned_pr=$?; [ "$unpinned_cc" = 0 ] && [ "$unpinned_pr" = 0 ] ) & P+=($!)
    done
    ok=0; for p in "${P[@]}"; do wait $p && ok=$((ok+1)); done
    b=$(now)
    echo "$N,$t,$wu,$(el $a $b),$((SS*N)),$ok" >> "$OUT/scaling_crc32c.csv"
    rm -f "${C[@]}"; unset C P
  done
  echo "   N=$N done"
done

# --- pinned control: one worker per physical core, region node first --------
RNODE=$(python3 - <<'PYEOF'
import glob
# node of the devdax region if EXP_DAX is set, else node 0
print(0)
PYEOF
)
mapfile -t PCPUS < <(lscpu -p=CPU,CORE,NODE | awk -F, -v rn="$RNODE" '
  /^[0-9]/ { key=$2","$3; if (!(key in seen)) { seen[key]=1; print ($3==rn?0:1) "," $3 "," $1 } }' \
  | sort -t, -k1,1n -k2,2n -k3,3n | cut -d, -f3)
NODE_CORES=$(lscpu -p=CPU,CORE,NODE | awk -F, -v rn="$RNODE" '
  /^[0-9]/ { key=$2","$3; if (!(key in seen) && $3==rn) { seen[key]=1; c++ } } END { print c+0 }')
MAXN=$(( ${#PCPUS[@]} / 2 ))
echo "N,trial,warmup,seconds,total_bytes,ok_pairs,pinned,within_node" > "$OUT/pinned_scaling_crc32c.csv"
echo "== V22b: pinned scaling under $FOLD, region node $RNODE ($NODE_CORES cores), K=$K (+$WARMUP) =="
for N in 1 2 4 6 8 12; do
  [ "$N" -le "$MAXN" ] || continue
  WN=$([ $((2*N)) -le "$NODE_CORES" ] && echo 1 || echo 0)
  for ((t=1;t<=K+WARMUP;t++)); do
    wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)
    declare -a C=() P=()
    a=$(now)
    for ((i=0;i<N;i++)); do
      c=$(region "v22p.$$.$i" "$REGION"); C+=("$c")
      pcpu=${PCPUS[$((2*i))]}; ccpu=${PCPUS[$((2*i+1))]}
      ( taskset -c "$pcpu" "$RUN" produce --path "$c" --input "$SCL" --size "$REGION" --fold "$FOLD" >/dev/null 2>&1 & pp=$!
        taskset -c "$ccpu" "$RUN" consume --path "$c" --size "$REGION" --fold "$FOLD" >/dev/null 2>&1; pinned_cc=$?
        wait $pp; pinned_pr=$?; [ "$pinned_cc" = 0 ] && [ "$pinned_pr" = 0 ] ) & P+=($!)
    done
    ok=0; for p in "${P[@]}"; do wait $p && ok=$((ok+1)); done
    b=$(now)
    echo "$N,$t,$wu,$(el $a $b),$((SS*N)),$ok,1,$WN" >> "$OUT/pinned_scaling_crc32c.csv"
    rm -f "${C[@]}"; unset C P
  done
  echo "   N=$N done"
done
rm -f "$SCL"

python3 - "$OUT/scaling_crc32c.csv" "$OUT/pinned_scaling_crc32c.csv" <<'PYEOF'
import csv, statistics, math, sys
for path in sys.argv[1:3]:
    rows=[r for r in csv.DictReader(open(path)) if r["warmup"]=="0" and r["ok_pairs"]==r["N"]]
    per={}
    for r in rows:
        per.setdefault(int(r["N"]),[]).append(float(r["total_bytes"])/float(r["seconds"])/2**20)
    print(f"-- {path.split('/')[-1]} --")
    base=None
    for n in sorted(per):
        v=per[n]; m=statistics.mean(v); e=2.045*statistics.stdev(v)/math.sqrt(len(v))
        if base is None: base=m
        print(f"  N={n}: {m:.0f} [{m-e:.0f}, {m+e:.0f}] MiB/s  eff={m/(n*base):.2f} (n={len(v)})")
PYEOF
