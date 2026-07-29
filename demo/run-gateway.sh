#!/usr/bin/env bash
# Full end-to-end demo of the deck's request path: the log-filter module
# (ported to the current epipe/http API) served by `wasm-direct gateway`
# over eDMA (io-uring), exercised exactly like slide 18's client call.
#
# Verified 2026-07-29 against Connected-Data-Lake @ 74465da0 with the
# working-tree changes listed in demo/VERIFIED.md applied.
#
# Prerequisite (one-time, root): sudo sysctl vm.nr_hugepages=128
set -euo pipefail

# Defaults to this branch checkout itself (self-contained source tree);
# point CDL_ROOT elsewhere to build against another checkout.
CDL_ROOT="${CDL_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
WORK="${WORK:-$(mktemp -d)}"
ADDR="${ADDR:-127.0.0.1:19000}"

grep -q '^HugePages_Total:\s*[1-9]' /proc/meminfo ||
  { echo 'no hugepages reserved: run `sudo sysctl vm.nr_hugepages=128`' >&2; exit 1; }

# 1) Build the gateway and the log-filter module (native cdylib + wasm32).
#    The watcher loads *.so as native modules and *.wasm as Wasm modules.
cargo build --manifest-path "$CDL_ROOT/Cargo.toml" -p wasm-direct
mkdir -p "$WORK/watch"
cargo build --manifest-path "$CDL_ROOT/Cargo.toml" -Z unstable-options \
  --artifact-dir "$WORK/watch" \
  -p wasm-direct-scenario-log-filter-http-server --features std
cargo build --manifest-path "$CDL_ROOT/Cargo.toml" -Z unstable-options \
  --artifact-dir "$WORK/watch" \
  -p wasm-direct-scenario-log-filter-http-server --features std \
  --target wasm32-unknown-unknown
rm -f "$WORK/watch/"*.rlib

# 2) Deterministic sample log (207 ERROR lines out of 20,000).
awk 'BEGIN{for(i=1;i<=20000;i++){
  lvl=(i%97==0)?"ERROR":"INFO";
  printf "2026-07-29 00:00:%02d node%d %s event code=%d\n", i%60, i%4, lvl, i
}}' > "$WORK/sample.log"

# 3) Start the gateway (the measured shape from experiment.sh).
"$CDL_ROOT/target/debug/wasm-direct" gateway --addr "$ADDR" --backlog 128 \
  --edma-kind io-uring --max-local-threads 4 --watcher-dir "$WORK/watch" \
  > "$WORK/gateway.log" 2>&1 &
GW=$!
trap 'kill "$GW" 2>/dev/null || true' EXIT
sleep 3

# 4) The deck's client call, three ways; every response must be
#    byte-identical to `grep ERROR`.
curl -sS -X POST \
  "http://$ADDR/scenario/log-filter/native?path=$WORK/sample.log&pattern=ERROR" \
  -o "$WORK/out-native.log"
diff <(grep ERROR "$WORK/sample.log") "$WORK/out-native.log" \
  && echo 'NATIVE ROUTE OK'

curl -sS -X POST \
  "http://$ADDR/scenario/log-filter/wasm?path=$WORK/sample.log&pattern=ERROR" \
  -o "$WORK/out-wasm.log"
diff <(grep ERROR "$WORK/sample.log") "$WORK/out-wasm.log" \
  && echo 'WASM ROUTE OK'

dd if="$WORK/sample.log" bs=64K status=none |
  curl -sS -X POST -H 'Transfer-Encoding: chunked' -T - \
    "http://$ADDR/scenario/log-filter/wasm?pattern=ERROR" \
    -o "$WORK/out-body.log"
diff <(grep ERROR "$WORK/sample.log") "$WORK/out-body.log" \
  && echo 'BODY-STREAM ROUTE OK'
