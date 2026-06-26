#!/usr/bin/env bash
# host-selftest.sh — build the Rust app and exercise the exact shared-memory IPC
# path the two guests will use, but entirely on the host: two separate processes
# mmap the SAME backing file and exchange messages through the bidirectional
# SPSC rings. This is the cross-VM mechanism (shared coherent memory + the ring
# protocol) under test; only the QEMU/guest enumeration is absent.
#
# This is the same check that was run during development; it passed end to end.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

COUNT="${COUNT:-100000}"
PAYLOAD="${PAYLOAD:-256}"
SIZE="${SIZE:-64M}"
BACK="$(mktemp /tmp/cxl_selftest.XXXXXX.raw)"
cleanup() { rm -f "$BACK"; }
trap cleanup EXIT

# A real /dev/dax device already has a fixed size; on the host the plain file
# stands in for it, so size it once up front. (The library never resizes its
# target, by design, since you must not truncate a DAX device.)
truncate -s "$SIZE" "$BACK"

echo "== building (release) =="
cargo build --release
BIN="$ROOT/target/release/cxl-ipc"

echo "== formatting region (node 1) on $BACK =="
"$BIN" init --path "$BACK" --node 1 --size "$SIZE"

echo "== starting echo server (node 1) in background =="
"$BIN" echo --path "$BACK" --node 1 --size "$SIZE" --timeout 30000 &
ECHO_PID=$!

# Give the echo side a moment to map and start polling.
sleep 0.3

echo "== running ping (node 2): $COUNT round-trips, ${PAYLOAD}B =="
set +e
"$BIN" ping --path "$BACK" --node 2 --size "$SIZE" --count "$COUNT" --payload "$PAYLOAD" --timeout 30000
PING_RC=$?
set -e

wait "$ECHO_PID" 2>/dev/null || true

if [[ $PING_RC -eq 0 ]]; then
  echo
  echo "SELFTEST PASSED (all $COUNT echoes matched their checksums)."
else
  echo "SELFTEST FAILED (ping exit=$PING_RC)." >&2
  exit 1
fi
