#!/usr/bin/env bash
# V3b — INDEPENDENT proof that the N-stream aggregate rise is genuine CROSS-CORE
# parallelism (not measurement inflation), via a different metric than wall-clock
# throughput: total CPU time consumed. Each N runs as ONE isolated batch (the
# tight back-to-back loop is what caused spurious TimedOut failures, so we space
# the batches and verify ok_pairs == N every time). If aggregate throughput
# rises with N AND total CPU-seconds (user+sys) rises ~linearly with N while
# wall-clock stays bounded, then N independent streams are running on N cores.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
CHUNK_BYTES="${CHUNK_BYTES:-65536}"
# The runner rejects a geometry whose data pool cannot hold two chunks
# per descriptor-ring entry, so its 1024-entry default is invalid for the
# region sizes this script uses. Derive the ring the region can carry.
ring_for() { echo $(( $(numfmt --from=iec "$1") / (2 * CHUNK_BYTES) )); }
RING_16M="${RING_16M:-$(ring_for 16M)}"
RING_64M="${RING_64M:-$(ring_for 64M)}"
K="${K_V3B:-30}"; SS=67108864   # 64 MiB stream/pair, 16M region (matches Exp C)
SCL="$TMP/in"; head -c "$SS" /dev/urandom > "$SCL"; cat "$SCL" >/dev/null
echo "N,trial,wall_s,cpu_user_s,cpu_sys_s,total_bytes,ok_pairs" > "$OUT/validate_v3b_cpuscaling.csv"

batch() {  # $1 = N ; spawns N isolated pairs, prints ok to $TMP/ok
  local N="$1"; declare -a P=() C=()
  for ((i=1;i<=N;i++)); do
    local c; c=$(region "r$i" 16M); C+=("$c")
    ( "$RUN" produce --path "$c" --input "$SCL" --size 16M --ring-capacity "$RING_16M" >/dev/null 2>&1 & local pp=$!
      "$RUN" consume --path "$c" --size 16M --ring-capacity "$RING_16M" >/dev/null 2>&1; local cc=$?
      wait $pp; local pr=$?; [ "$cc" = 0 ] && [ "$pr" = 0 ] ) & P+=($!)
  done
  local ok=0; for p in "${P[@]}"; do wait $p && ok=$((ok+1)); done
  rm -f "${C[@]}"; echo "$ok" > "$TMP/ok"
}
export -f batch; export RUN TMP SCL

echo "== V3b: CPU-utilization scaling, N in {1 2 4 8 16}, K=$K isolated batches =="
for N in 1 2 4 8 16; do
  for ((t=1;t<=K;t++)); do
    /usr/bin/time -f '%e %U %S' -o "$TMP/tm" bash -c "batch $N"
    read e u sy < "$TMP/tm"; ok=$(cat "$TMP/ok")
    echo "$N,$t,$e,$u,$sy,$((SS*N)),$ok" >> "$OUT/validate_v3b_cpuscaling.csv"
    sleep 0.3   # space batches so no back-to-back load artifact
  done
  echo "   N=$N done"
done
rm -rf "$TMP"
echo "   -> validate_v3b_cpuscaling.csv ($(($(wc -l < "$OUT/validate_v3b_cpuscaling.csv")-1)) rows)"