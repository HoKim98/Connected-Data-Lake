#!/usr/bin/env bash
# One-shot real-Device-DAX campaign: reruns the full quantitative suite with
# every shared region on EXP_DAX (default /dev/dax0.0) through regionlib's
# `<device>@<offset>` provider, on one kernel, in one session ordering. Each
# stage emits the same CSVs as when run individually (they overwrite), so
# analyze.py regenerates REPORT.md from all-Device-DAX data afterwards.
#
# The protocol-level harnesses (containment/early-contain 200-trial replay,
# bounded-state explorer and va_guard) are substrate-independent tests; they rerun here so
# every number in the refreshed report comes from the same kernel and session.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export EXP_REPO="$REPO"
export EXP_DAX="${EXP_DAX:-/dev/dax0.0}"
OUT="$REPO/target/experiments"
LOG="$OUT/dax-campaign.log"
mkdir -p "$OUT/raw"

[ -c "$EXP_DAX" ] || { echo "FATAL: $EXP_DAX is not a character device" >&2; exit 1; }

_dax="$(basename "$EXP_DAX")"
{
  echo "=== real-Device-DAX campaign start $(date -Is) ==="
  echo "kernel : $(uname -r)"
  echo "device : $EXP_DAX size=$( { cat "/sys/bus/dax/devices/$_dax/size" || cat "/sys/class/dax/$_dax/size"; } 2>/dev/null ) align=$( { cat "/sys/bus/dax/devices/$_dax/align" || cat "/sys/class/dax/$_dax/align"; } 2>/dev/null )"
  echo "cmdline: $(cat /proc/cmdline)"
} | tee "$LOG"

FAILED=0
stage() { # stage <name> <cmd...>
  local n="$1"; shift
  echo "=== [$n] start $(date -Is) ===" | tee -a "$LOG"
  local a rc
  a=$(date +%s)
  "$@" >> "$LOG" 2>&1; rc=$?
  echo "=== [$n] done rc=$rc ($(( $(date +%s) - a ))s) ===" | tee -a "$LOG"
  [ "$rc" -eq 0 ] || FAILED=1
}

stage build           bash "$REPO/hack/cxl-experiments/run.sh" build
stage run_experiments bash "$SCRIPTS/run_experiments.sh"
stage validate_suite  bash "$SCRIPTS/validate_experiments.sh"
stage v3b_cpuscaling  bash "$SCRIPTS/validate_v3b_cpuscaling.sh"
stage v5_foldcost     bash "$SCRIPTS/validate_v5_foldcost.sh"
stage v6_interleaved  bash "$SCRIPTS/validate_v6_interleaved.sh"
stage v7_pinned       bash "$SCRIPTS/validate_v7_pinned_scaling.sh"
stage v8_foldfn       bash "$SCRIPTS/validate_v8_foldfn.sh"
stage v9_geometry     bash "$SCRIPTS/validate_v9_geometry.sh"
stage v10_numa        bash "$SCRIPTS/validate_v10_numa_latency.sh"
stage v11_second      bash "$SCRIPTS/validate_v11_second_transport.sh"
stage v12_foldchoice  bash "$SCRIPTS/validate_v12_transport_foldfn.sh"
stage v13_rtt         bash "$SCRIPTS/validate_v13_roundtrip_latency.sh"
stage v14_rss         bash "$SCRIPTS/validate_v14_rss.sh"
stage localbw         bash "$SCRIPTS/measure_localbw.sh"
stage p_fanout        bash "$SCRIPTS/validate_p_fanout.sh"
stage p_practicality  bash "$SCRIPTS/validate_p_practicality.sh"
stage early_contain   cargo test -p demo-cxl-guest-runner --profile bench early_contain -- --nocapture
stage v19_lockfree    bash "$SCRIPTS/validate_v19_lockfree.sh"
stage v16_fuzz        bash "$SCRIPTS/validate_v16_fuzz.sh"
stage v17_forgery     env N_V17=1000 bash "$SCRIPTS/validate_v17_geometry_forgery.sh"
stage v18_rtt_decomp  bash "$SCRIPTS/validate_v18_rtt_decomposition.sh"

echo "=== campaign done $(date -Is) FAILED=$FAILED ===" | tee -a "$LOG"
exit "$FAILED"
