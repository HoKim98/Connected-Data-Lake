#!/usr/bin/env bash
# V19 — the zero-copy data path takes NO blocking lock (lock-freedom audit).
#
# Claim under test: every cross-peer interaction of the shared-region protocol
# (descriptor publish/observe, slot allocate/recycle, epoch records, refcount
# lifetime, and the wait loops on shared state) is an atomic load/store/RMW;
# waits are bounded in-memory polling, never a blocking primitive.
#
# Mechanism: on Linux every blocking synchronization primitive (mutex,
# condvar, park, channel wait) reaches the kernel as a futex(2) call under
# contention, and a per-buffer blocking design would issue futexes in
# proportion to the number of chunks moved. So we count futex-family syscalls
# with strace at TWO stream sizes an order of magnitude apart (chunk counts
# differ ~8x). PASS iff the counts are size-INVARIANT (any constant residue is
# process setup/teardown, not the per-buffer path) — and the absolute counts
# are reported. Spinlocks built from atomics would not show here; their
# absence is established by the authored bounded protocol model and code audit
# (the checked handshake has no mutual-exclusion flag at all).
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
GUEST="${GUEST:-$REPO/target/release/libdemo_cxl_guest.so}"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"
mkdir -p "$OUT" "$TMP"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V19:-10}"
SMALL="${SMALL_V19:-67108864}"     # 64 MiB  (1024 chunks)
LARGE="${LARGE_V19:-536870912}"    # 512 MiB (8192 chunks)
FUTEX='futex,futex_waitv,futex_wake,futex_wait,futex_requeue'
[ -x "$RUN" ] || { echo "FATAL: runner missing" >&2; exit 1; }

count_futex() { # $1 tracefile -> number of futex-family calls
  grep -cE '(^|\s)(futex|futex_waitv|futex_wake|futex_wait|futex_requeue)\(' "$1" 2>/dev/null || true
}

echo "size,trial,role,futex_calls,chunks" > "$OUT/validate_v19_lockfree.csv"
echo "== V19: lock-freedom futex audit, K=$K per size =="

# Positive control: the tracer must SEE futex calls where they exist, or the
# zero counts below prove nothing. A two-thread rendezvous (Event wait/set)
# must block, so it must futex; its count is recorded alongside the data.
strace -f -qq -e signal=none -e "trace=$FUTEX" -o "$TMP/v19_ctrl"   python3 -c "
import threading, time
e = threading.Event()
t = threading.Thread(target=e.wait)
t.start(); time.sleep(0.05); e.set(); t.join()" >/dev/null 2>&1
CTRL=$(count_futex "$TMP/v19_ctrl")
echo "0,0,threaded_control,$CTRL,0" >> "$OUT/validate_v19_lockfree.csv"
echo "   positive control: $CTRL futex calls (must be > 0)"
[ "${CTRL:-0}" -gt 0 ] || { echo "FATAL: tracer saw no futex in the threaded control" >&2; exit 1; }
for SZ in "$SMALL" "$LARGE"; do
  D="$TMP/v19.$SZ.bin"; head -c "$SZ" /dev/urandom > "$D"; cat "$D" >/dev/null
  CH=$(( SZ / 65536 ))
  for ((t=1;t<=K;t++)); do
    C=$(region v19 16M)
    strace -f -qq -e signal=none -e "trace=$FUTEX" -o "$TMP/v19_prod" \
      "$RUN" produce --path "$C" --input "$D" --size 16M >/dev/null 2>&1 & P=$!
    strace -f -qq -e signal=none -e "trace=$FUTEX" -o "$TMP/v19_cons" \
      "$RUN" consume --path "$C" --size 16M >/dev/null 2>&1; cr=$?
    wait $P; pr=$?
    if [ "$pr" = 0 ] && [ "$cr" = 0 ]; then
      echo "$SZ,$t,produce,$(count_futex "$TMP/v19_prod"),$CH" >> "$OUT/validate_v19_lockfree.csv"
      echo "$SZ,$t,consume,$(count_futex "$TMP/v19_cons"),$CH" >> "$OUT/validate_v19_lockfree.csv"
    fi
  done
  echo "   size=$SZ done"
done

# Request-response arm: the same zero-blocking discipline must hold for the
# second transport. K trials of checksummed ping/echo round trips under the
# same tracer; both roles' futex counts are recorded.
P_RR="${P_RR_V19:-4096}"; C_RR="${C_RR_V19:-2000}"; SZ_RR="${SZ_RR_V19:-64M}"
if [ -e "$GUEST" ]; then
  for ((t=1;t<=K;t++)); do
    F=$(region v19rr "$SZ_RR")
    "$RUN" init --path "$F" --size "$SZ_RR" --payload "$P_RR" --guest "$GUEST" >/dev/null 2>&1 || { rm -f "$F"; continue; }
    strace -f -qq -e signal=none -e "trace=$FUTEX" -o "$TMP/v19_echo" \
      "$RUN" echo --path "$F" --size "$SZ_RR" --guest "$GUEST" >/dev/null 2>&1 & E=$!
    strace -f -qq -e signal=none -e "trace=$FUTEX" -o "$TMP/v19_ping" \
      "$RUN" ping --path "$F" --size "$SZ_RR" --guest "$GUEST" --count "$C_RR" --payload "$P_RR" >/dev/null 2>&1; gr=$?
    wait $E; er=$?
    if [ "$gr" = 0 ] && [ "$er" = 0 ]; then
      echo "$P_RR,$t,ping,$(count_futex "$TMP/v19_ping"),$C_RR" >> "$OUT/validate_v19_lockfree.csv"
      echo "$P_RR,$t,echo,$(count_futex "$TMP/v19_echo"),$C_RR" >> "$OUT/validate_v19_lockfree.csv"
    fi
    rm -f "$F"
  done
  echo "   request-response arm done"
else
  echo "   request-response arm skipped: guest .so missing"
fi

python3 - "$OUT/validate_v19_lockfree.csv" <<'PYEOF'
import csv, statistics, sys
rows = list(csv.DictReader(open(sys.argv[1])))
by = {}
for r in rows:
    by.setdefault((r["role"], int(r["size"])), []).append(int(r["futex_calls"]))
sizes = sorted(set(int(r["size"]) for r in rows if r["role"] in ("produce", "consume")))
ok = True
for role in ("produce", "consume"):
    means = [statistics.mean(by[(role, s)]) for s in sizes]
    chunks = [s // 65536 for s in sizes]
    per_chunk = (means[-1] - means[0]) / (chunks[-1] - chunks[0])
    print(f"{role}: futex mean {means[0]:.1f} @ {chunks[0]} chunks -> "
          f"{means[-1]:.1f} @ {chunks[-1]} chunks; per-chunk slope {per_chunk:+.4f}")
    # PASS iff the per-chunk futex slope is indistinguishable from zero: the
    # 8x chunk-count increase must add (essentially) no futex calls.
    if abs(per_chunk) > 0.001:
        ok = False
rr = {role: [int(r["futex_calls"]) for r in rows if r["role"] == role]
      for role in ("ping", "echo")}
for role, vals in rr.items():
    if vals:
        mx = max(vals)
        print(f"{role}: futex max {mx} over {len(vals)} trials of round-trip traffic")
        if mx != 0:
            ok = False
print("V19", "PASS: futex count size-invariant — per-buffer path takes no blocking primitive"
      if ok else "FAIL: futex count scales with chunk count — blocking primitive on the data path")
sys.exit(0 if ok else 1)
PYEOF
