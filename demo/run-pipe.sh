#!/usr/bin/env bash
# Native ePipe DSL demo: the deck's log-filter operation running on the
# wasm-direct binary with eDMA (io-uring), plus a gateway boot check.
#
# Verified 2026-07-29 against Connected-Data-Lake @ 74465da0 with the four
# working-tree fixes listed in demo/VERIFIED.md applied.
#
# Prerequisite (one-time, root): the eDMA slab pools allocate locked,
# populated HugeTLB mappings — reserve 2 MiB hugepages first:
#   sudo sysctl vm.nr_hugepages=128
set -euo pipefail

# Defaults to this branch checkout itself (self-contained source tree);
# point CDL_ROOT elsewhere to build against another checkout.
CDL_ROOT="${CDL_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
WORK="${WORK:-$(mktemp -d)}"

grep -q '^HugePages_Total:\s*[1-9]' /proc/meminfo ||
  { echo 'no hugepages reserved: run `sudo sysctl vm.nr_hugepages=128`' >&2; exit 1; }

# 1) Build the gateway/pipe binary.
cargo build --locked --manifest-path "$CDL_ROOT/Cargo.toml" -p wasm-direct
WD="$CDL_ROOT/target/debug/wasm-direct"

# 2) Deterministic sample log (207 ERROR lines out of 20,000).
awk 'BEGIN{for(i=1;i<=20000;i++){
  lvl=(i%97==0)?"ERROR":"INFO";
  printf "2026-07-29 00:00:%02d node%d %s event code=%d\n", i%60, i%4, lvl, i
}}' > "$WORK/sample.log"

# 3) The deck's operation as a native ePipe pipeline.
#    (DSL values are bare tokens; paths must match [/._~a-zA-Z0-9-]+.)
rm -f "$WORK/out.log"
"$WD" pipe "filesrc path=$WORK/sample.log ! grep pattern=ERROR ! interpolate ! filesink path=$WORK/out.log"

diff <(grep ERROR "$WORK/sample.log") "$WORK/out.log" \
  && echo 'PIPE OK: output identical to grep ERROR'

# 4) Gateway boot check: HTTP up with io-uring eDMA; 404 is the expected
#    answer while the watcher directory holds no modules.
mkdir -p "$WORK/watch"
"$WD" gateway --addr 127.0.0.1:19000 --backlog 128 --edma-kind io-uring \
  --max-local-threads 4 --watcher-dir "$WORK/watch" >"$WORK/gateway.log" 2>&1 &
GW=$!
sleep 2
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  'http://127.0.0.1:19000/scenario/log-filter/native?pattern=ERROR')
kill "$GW" 2>/dev/null || true
[ "$CODE" = 404 ] && echo 'GATEWAY OK: HTTP listener up (404 with empty watcher dir)' \
  || { echo "unexpected HTTP $CODE"; exit 1; }
