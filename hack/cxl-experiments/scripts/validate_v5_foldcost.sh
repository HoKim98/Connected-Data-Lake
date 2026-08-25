#!/usr/bin/env bash
# V5 — PROVE the throughput "limitation" is the single-thread integrity FOLD,
# not the transport. Independent of the original throughput experiment.
#
#   fold_ceiling     : fnvfold < BIG        (one FNV pass, no transport)
#   checksummed_pipe : cat BIG | fnvfold    (copy transport that ALSO verifies)
#   zerocopy         : produce ∥ consume    (0-copy transport, verifies, 2 passes)
#   raw_pipe         : cat BIG | cat        (copy transport, NO verification)
#
# If zerocopy ≈ fold_ceiling ≈ checksummed_pipe  «  raw_pipe, then the cost is
# integrity verification (present in any verifying transport), and raw pipe is
# faster ONLY because it skips verification — so no transport-speed deficit is
# attributable to the zero-copy design.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"   # bench = release + fat LTO, opt-level 3, debug symbols kept, unstripped
OUT="$REPO/target/experiments/raw"                       # result data only
BIN="$REPO/target/release"                            # cargo-built exp-* bins
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
CHUNK_BYTES="${CHUNK_BYTES:-65536}"
# The runner rejects a geometry whose data pool cannot hold two chunks
# per descriptor-ring entry, so its 1024-entry default is invalid for the
# region sizes this script uses. Derive the ring the region can carry.
ring_for() { echo $(( $(numfmt --from=iec "$1") / (2 * CHUNK_BYTES) )); }
RING_16M="${RING_16M:-$(ring_for 16M)}"
RING_64M="${RING_64M:-$(ring_for 64M)}"
K="${K_V5:-30}"; STREAM="${STREAM:-268435456}"   # 256 MiB
now(){ date +%s.%N; }; elapsed(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }

echo "== building fnvfold (bench profile = release + fat LTO, opt-level 3, unstripped; matches methodology) =="
cargo build -p cxl-experiments --profile bench --bin exp-fnvfold 2>&1 | tail -1
[ -x "$BIN/exp-fnvfold" ] || { echo "FATAL: exp-fnvfold build failed"; exit 1; }

BIG="$TMP/big.bin"; head -c "$STREAM" /dev/urandom > "$BIG"; cat "$BIG" >/dev/null
echo "trial,condition,seconds,bytes" > "$OUT/validate_v5_foldcost.csv"
zc(){ local c; c=$(region v5 16M)
  "$RUN" produce --path "$c" --input "$BIG" --size 16M --ring-capacity "$RING_16M" >/dev/null 2>&1 & local p=$!
  "$RUN" consume --path "$c" --size 16M --ring-capacity "$RING_16M" >/dev/null 2>&1; wait $p; rm -f "$c"; }
echo "== V5: K=$K trials, stream=$STREAM =="
for ((t=1;t<=K;t++)); do
  a=$(now); "$BIN/exp-fnvfold" < "$BIG" >/dev/null; b=$(now); echo "$t,fold_ceiling,$(elapsed $a $b),$STREAM" >> "$OUT/validate_v5_foldcost.csv"
  a=$(now); cat "$BIG" | "$BIN/exp-fnvfold" >/dev/null; b=$(now); echo "$t,checksummed_pipe,$(elapsed $a $b),$STREAM" >> "$OUT/validate_v5_foldcost.csv"
  a=$(now); zc; b=$(now); echo "$t,zerocopy,$(elapsed $a $b),$STREAM" >> "$OUT/validate_v5_foldcost.csv"
  a=$(now); cat "$BIG" | cat >/dev/null; b=$(now); echo "$t,raw_pipe,$(elapsed $a $b),$STREAM" >> "$OUT/validate_v5_foldcost.csv"
done
rm -rf "$TMP"
echo "   -> validate_v5_foldcost.csv ($(($(wc -l < "$OUT/validate_v5_foldcost.csv")-1)) rows)"