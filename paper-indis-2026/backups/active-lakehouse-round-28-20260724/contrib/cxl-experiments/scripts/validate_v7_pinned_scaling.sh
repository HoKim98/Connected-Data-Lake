#!/usr/bin/env bash
# V7 — scaling with pinned workers, one PHYSICAL core per worker, filling the
# shared region's memory node first. The region has a physical location (a
# Device-DAX region reports its NUMA node; a NUMA-aware deployment places
# workers there), so the sweep has two regimes: node-local (2N workers within
# the region node's physical cores) and cross-socket (workers spill onto the
# other node's physical cores). SMT siblings are never used, so neither regime
# is confounded by sibling sharing; the topology (which logical CPU is which
# physical core on which node) is derived from lscpu at runtime, nothing
# hardcoded. The CSV marks each row's regime in `within_node`.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V7:-30}"; WARMUP="${WARMUP:-3}"; SS="${SS:-268435456}"; REGION="${REGION:-16M}"  # 256 MiB/stream
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
[ -x "$RUN" ] || { echo "FATAL: runner missing"; exit 1; }

# The shared region's NUMA node (a Device-DAX region reports target_node;
# the file-backed local check has no fixed home and uses node 0's cores first).
RNODE=0
if [ -n "${EXP_DAX:-}" ]; then
  RNODE=$(cat "/sys/bus/dax/devices/$(basename "$EXP_DAX")/target_node" 2>/dev/null || echo 0)
  case "$RNODE" in ''|*[!0-9]*) RNODE=0;; esac
fi
# One logical CPU per physical core: region node's cores first, then the rest.
mapfile -t PCPUS < <(lscpu -p=CPU,CORE,NODE | awk -F, -v rn="$RNODE" '
  /^[0-9]/ { key=$2","$3; if (!(key in seen)) { seen[key]=1; print ($3==rn?0:1) "," $3 "," $1 } }'   | sort -t, -k1,1n -k2,2n -k3,3n | cut -d, -f3)
NODE_CORES=$(lscpu -p=CPU,CORE,NODE | awk -F, -v rn="$RNODE" '
  /^[0-9]/ { key=$2","$3; if (!(key in seen) && $3==rn) { seen[key]=1; c++ } } END { print c+0 }')
MAXN=$(( ${#PCPUS[@]} / 2 ))

SCL="$TMP/v7in"; head -c "$SS" /dev/urandom > "$SCL"; cat "$SCL" >/dev/null
echo "N,trial,warmup,seconds,total_bytes,ok_pairs,pinned,within_node" > "$OUT/validate_v7_pinned_scaling.csv"
echo "== V7: pinned scaling, region node $RNODE ($NODE_CORES physical cores), $MAXN max pairs, K=$K (+$WARMUP warmup) =="
for N in 1 2 4 6 8 12; do
  [ "$N" -le "$MAXN" ] || { echo "   N=$N skipped (> $MAXN physical-core pairs)"; continue; }
  WN=$([ $((2*N)) -le "$NODE_CORES" ] && echo 1 || echo 0)
  for ((t=1;t<=K+WARMUP;t++)); do
    wu=$([ "$t" -le "$WARMUP" ] && echo 1 || echo 0)
    declare -a C=() P=()
    a=$(now)
    for ((i=0;i<N;i++)); do
      c=$(region "v7.$$.$i" "$REGION"); C+=("$c")
      pcpu=${PCPUS[$((2*i))]}; ccpu=${PCPUS[$((2*i+1))]}
      ( taskset -c "$pcpu" "$RUN" produce --path "$c" --input "$SCL" --size "$REGION" >/dev/null 2>&1 & pp=$!
        taskset -c "$ccpu" "$RUN" consume --path "$c" --size "$REGION" >/dev/null 2>&1; cc=$?
        wait $pp; pr=$?; [ "$cc" = 0 ] && [ "$pr" = 0 ] ) & P+=($!)
    done
    ok=0; for p in "${P[@]}"; do wait $p && ok=$((ok+1)); done
    b=$(now)
    echo "$N,$t,$wu,$(el $a $b),$((SS*N)),$ok,1,$WN" >> "$OUT/validate_v7_pinned_scaling.csv"
    rm -f "${C[@]}"; unset C P
  done
  echo "   N=$N done"
done
rm -f "$SCL"
echo "   -> validate_v7_pinned_scaling.csv ($(($(wc -l < "$OUT/validate_v7_pinned_scaling.csv")-1)) rows)"
