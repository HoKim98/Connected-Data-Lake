#!/usr/bin/env bash
# Axis-1 intra-node interconnect: measure local memory bandwidth (memcpy + streaming
# read) with n>=30 trials, TRACEABLE to raw/membw_localbw.csv. Built with the
# production profile (release + fat LTO) like the other exp-* bins.
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
OUT="${EXP_RESULTS:-$REPO/target/experiments}/raw"; mkdir -p "$OUT"
K="${K_LOCALBW:-40}"   # n >= 30
echo "== building exp-localbw (production profile) =="
cargo build -p cxl-experiments --profile production --bin exp-localbw 2>&1 | tail -1
"$REPO/target/production/exp-localbw" "$K" > "$OUT/membw_localbw.csv"
echo "   wrote $(($(wc -l < "$OUT/membw_localbw.csv")-1)) rows -> membw_localbw.csv (K=$K trials x {memcpy,read})"
