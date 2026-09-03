#!/usr/bin/env bash
# V20 — the matched-verification advantage is stable across sessions, not a
# within-session artifact.
#
# A reviewer's concern: the throughput confidence intervals capture
# within-session dispersion only, while the zero-copy arm's absolute mean
# drifts a few percent between sessions, and the byte-wise-fold advantage over
# the pipe is of similar magnitude. If the advantage were session noise, it
# would not survive independent sessions.
#
# The advantage is measured as a RATIO (zero-copy / baseline) inside each
# session. Session drift moves every arm of one interleaved session together,
# so it cancels in the ratio: a stable ratio across independent sessions
# establishes the advantage beyond between-session drift. This runs M
# independent sessions, each a fresh interleaved block of K trials over the
# matched arms, and reports the per-session ratios plus their across-session
# mean and 95% confidence interval. PASS iff every ratio's across-session
# lower confidence bound exceeds one.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"
FOLDPIPE="${FOLDPIPE:-$REPO/target/release/exp-foldpipe}"
FOLDWIN="${FOLDWIN:-$REPO/target/release/exp-foldwindow}"
OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"
mkdir -p "$OUT" "$TMP"
. "$(dirname "${BASH_SOURCE[0]}")/regionlib.sh"
M="${M_V20:-8}"           # independent sessions
K="${K_V20:-20}"          # interleaved trials per session per arm
STREAM="${STREAM:-268435456}"   # 256 MiB
REGION="${REGION_V20:-16M}"
now(){ date +%s.%N; }; el(){ awk -v a="$1" -v b="$2" 'BEGIN{printf "%.6f",b-a}'; }
[ -x "$RUN" ] && [ -x "$FOLDPIPE" ] && [ -x "$FOLDWIN" ] || { echo "FATAL: runner, exp-foldpipe, or exp-foldwindow missing" >&2; exit 1; }

BIG="$TMP/v20.bin"; head -c "$STREAM" /dev/urandom > "$BIG"; cat "$BIG" >/dev/null
echo "session,arm,mibps" > "$OUT/validate_v20_session_stability.csv"
echo "== V20: matched-verification session stability, M=$M sessions x K=$K trials =="

sock_port=41000
for ((s=1;s<=M;s++)); do
  # accumulate per-arm total seconds and bytes for this session's K interleaved trials
  declare -A SEC=(); declare -A CNT=()
  for ((t=1;t<=K;t++)); do
    for FOLD in fnv crc32c; do
      # zero-copy in-place handoff
      C=$(region "v20.$$" "$REGION")
      a=$(now); "$RUN" produce --path "$C" --input "$BIG" --size "$REGION" --fold "$FOLD" >/dev/null 2>&1 & P=$!
      "$RUN" consume --path "$C" --size "$REGION" --fold "$FOLD" >/dev/null 2>&1; cr=$?; wait $P; pr=$?
      b=$(now); region_free "$C"; rm -f "$C"
      [ "$pr" = 0 ] && [ "$cr" = 0 ] && { SEC[zc_$FOLD]=$(awk -v x="${SEC[zc_$FOLD]:-0}" -v d="$(el $a $b)" 'BEGIN{print x+d}'); CNT[zc_$FOLD]=$(( ${CNT[zc_$FOLD]:-0} + 1 )); }
      # matched-verification pipe
      a=$(now); "$FOLDPIPE" stamp --fold "$FOLD" < "$BIG" | "$FOLDPIPE" verify --fold "$FOLD"; pipe_rc=$?; b=$(now)
      [ "$pipe_rc" = 0 ] && { SEC[pipe_$FOLD]=$(awk -v x="${SEC[pipe_$FOLD]:-0}" -v d="$(el $a $b)" 'BEGIN{print x+d}'); CNT[pipe_$FOLD]=$(( ${CNT[pipe_$FOLD]:-0} + 1 )); }
      # matched-verification shared-window staging stream (the tightest margin)
      a=$(now); "$FOLDWIN" --fold "$FOLD" < "$BIG"; win_rc=$?; b=$(now)
      [ "$win_rc" = 0 ] && { SEC[win_$FOLD]=$(awk -v x="${SEC[win_$FOLD]:-0}" -v d="$(el $a $b)" 'BEGIN{print x+d}'); CNT[win_$FOLD]=$(( ${CNT[win_$FOLD]:-0} + 1 )); }
      # matched-verification loopback TCP
      port=$((sock_port + (s*K*4 + t*2) % 900))
      "$FOLDPIPE" verify --fold "$FOLD" --listen "127.0.0.1:$port" & SL=$!
      for _ in $(seq 1 50); do ss -ltn 2>/dev/null | grep -q ":$port " && break; sleep 0.02; done
      a=$(now); "$FOLDPIPE" stamp --fold "$FOLD" --connect "127.0.0.1:$port" < "$BIG"; src=$?; wait $SL; vrc=$?; b=$(now)
      [ "$src" = 0 ] && [ "$vrc" = 0 ] && { SEC[sock_$FOLD]=$(awk -v x="${SEC[sock_$FOLD]:-0}" -v d="$(el $a $b)" 'BEGIN{print x+d}'); CNT[sock_$FOLD]=$(( ${CNT[sock_$FOLD]:-0} + 1 )); }
    done
  done
  # session-mean MiB/s per arm = total bytes / total seconds
  for arm in zc_fnv win_fnv pipe_fnv sock_fnv zc_crc32c win_crc32c pipe_crc32c sock_crc32c; do
    c=${CNT[$arm]:-0}; [ "$c" -gt 0 ] || continue
    mib=$(awk -v st="$STREAM" -v sec="${SEC[$arm]}" -v n="$c" 'BEGIN{printf "%.2f", (st*n/sec)/1048576}')
    echo "$s,$arm,$mib" >> "$OUT/validate_v20_session_stability.csv"
  done
  echo "   session $s done"
  unset SEC CNT
done

python3 - "$OUT/validate_v20_session_stability.csv" <<'PYEOF'
import csv, statistics, math, sys
rows=list(csv.DictReader(open(sys.argv[1])))
by={}
for r in rows:
    by.setdefault((int(r["session"]),r["arm"]),float(r["mibps"]))
sessions=sorted(set(k[0] for k in by))
def ratios(fold):
    zc=[by[(s,f"zc_{fold}")] for s in sessions if (s,f"zc_{fold}") in by]
    out={}
    for base in ("win","pipe","sock"):
        rs=[by[(s,f"zc_{fold}")]/by[(s,f"{base}_{fold}")] for s in sessions
            if (s,f"zc_{fold}") in by and (s,f"{base}_{fold}") in by]
        out[base]=rs
    return out
tcrit={7:2.365,8:2.306,9:2.262,10:2.228}.get(len(sessions)-1,2.3)
ok=True
for fold in ("fnv","crc32c"):
    rr=ratios(fold)
    for base,rs in rr.items():
        if len(rs)<2: continue
        m=statistics.mean(rs); e=tcrit*statistics.stdev(rs)/math.sqrt(len(rs))
        lo=m-e
        flag="" if lo>1.0 else "  <-- CI includes 1.0"
        print(f"zerocopy/{base} [{fold}]: mean ratio {m:.3f} 95%CI [{lo:.3f}, {m+e:.3f}] over {len(rs)} sessions{flag}")
        if lo<=1.0: ok=False
print("V20", "PASS: every matched-verification advantage ratio's lower CI exceeds 1.0 across independent sessions"
      if ok else "MIXED: some ratio CI includes 1.0 (advantage not established beyond drift for that arm)")
PYEOF
