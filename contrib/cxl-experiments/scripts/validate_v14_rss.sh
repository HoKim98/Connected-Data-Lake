#!/usr/bin/env bash
# V14 — MEASUREMENT-based in-place-read confirmation (independent of the code
# audit and the destructive byte-flip). If the consumer read the payload in
# place, its resident set is bounded by the POOL, not the stream: streaming a
# much larger stream through the same small pool must not grow resident memory.
# A hidden per-stream copy would make resident memory scale with the stream.
#
# The kernel (not the runner) accounts max RSS and page faults via /usr/bin/time,
# so a copy cannot hide from it. We stream 256 MiB and 1 GiB through the SAME
# 16 MiB pool and report the consumer's max RSS; it should stay ~constant.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/production/cxl-guest-runner}"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$TMP" "$OUT"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
K="${K_V14:-5}"; TIMEV="${TIMEV:-/usr/bin/time}"
[ -x "$RUN" ] || { echo "FATAL: runner missing"; exit 1; }
[ -x "$TIMEV" ] || { echo "FATAL: /usr/bin/time missing"; exit 1; }
echo "trial,stream_mib,max_rss_kb,minor_faults" > "$OUT/validate_v14_rss.csv"
echo "== V14: consumer resident set vs stream size (pool fixed at 16 MiB) =="
for STREAM_MIB in 256 1024; do
  BIG="$TMP/v14.$STREAM_MIB.bin"; head -c "$((STREAM_MIB*1048576))" /dev/urandom > "$BIG"; cat "$BIG" >/dev/null
  for ((t=1;t<=K;t++)); do
    c=$(region v14 16M)
    "$RUN" produce --path "$c" --input "$BIG" --size 16M >/dev/null 2>&1 & p=$!
    m="$TMP/v14.time.$t"
    "$TIMEV" -v "$RUN" consume --path "$c" --size 16M >/dev/null 2>"$m"; wait $p
    rss=$(awk -F': ' '/Maximum resident set size/{print $2}' "$m")
    mf=$(awk -F': ' '/Minor \(reclaiming/{print $2}' "$m")
    echo "$t,$STREAM_MIB,${rss:-NA},${mf:-NA}" >> "$OUT/validate_v14_rss.csv"
    rm -f "$c" "$m"
  done
  rm -f "$BIG"
  echo "   stream=${STREAM_MIB} MiB done"
done
echo "   -> validate_v14_rss.csv"
awk -F, 'NR>1{s[$2]+=$3;n[$2]++} END{for(x in s) printf "   stream=%s MiB : mean max RSS = %.0f KiB (%.1f MiB)\n", x, s[x]/n[x], s[x]/n[x]/1024}' "$OUT/validate_v14_rss.csv"
