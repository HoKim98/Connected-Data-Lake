#!/usr/bin/env bash
# Axis-1 intra-node interconnect: measure local memory bandwidth (memcpy + streaming
# read) with n>=30 trials, TRACEABLE to raw/membw_localbw.csv. Built with the
# bench profile (release + fat LTO, opt-level 3, unstripped) like the other exp-* bins.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
OUT="${EXP_RESULTS:-$REPO/target/experiments}/raw"; mkdir -p "$OUT"
K="${K_LOCALBW:-40}"   # n >= 30
echo "== building exp-localbw (bench profile) =="
cargo build -p cxl-experiments --profile bench --bin exp-localbw 2>&1 | tail -1
"$REPO/target/release/exp-localbw" "$K" > "$OUT/membw_localbw.csv"
echo "   wrote $(($(wc -l < "$OUT/membw_localbw.csv")-1)) rows -> membw_localbw.csv (K=$K trials x {memcpy,read})"
