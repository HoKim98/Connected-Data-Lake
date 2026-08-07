#!/bin/sh
set -eu

# Reproduction step 4: recompute every reported value from the emitted
# records alone and compare the recomputation to the reported grid.
# CAMPAIGN_ROOT holds one directory per condition; ANALYSIS_JSON is the
# grid the article reports.

if [ "$#" -ne 2 ]; then
    echo 'usage: 40-reproduce-grid.sh CAMPAIGN_ROOT ANALYSIS_JSON' >&2
    exit 64
fi
root=$1
analysis=$2
here=$(dirname "$0")

python3 "$here/../independent-reproducer/reproduce_r11.py" \
    --campaign-root "$root" \
    --analysis-json "$analysis"
python3 "$here/../independent-reproducer/compare_r11.py" \
    --campaign-root "$root" \
    --analysis-json "$analysis"
