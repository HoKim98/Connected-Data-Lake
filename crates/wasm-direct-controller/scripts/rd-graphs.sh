#!/usr/bin/env bash
# Gateway installs this as a single job every ten minutes with bash, curl,
# jq, awk, cmp, and flock on PATH. The optional argument pins an evidence
# file for replay. A scheduled run selects the highest measured release.
set -euo pipefail
export PATH=/usr/bin:/bin
origin=${VPN_MEMORY_ORIGIN:-http://memory.hoya.svc.ops.openark}
base=memory/live/conductor
dataset=$base/files/20261207-conductor-vpn-paths
source_name=${1:-}
graph=$base/graphs.tsv
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
exec 9>"${TMPDIR:-/tmp}/conductor-rd-graphs.lock"
flock -n 9

get() { curl -fsS --max-time 30 "$origin/raw/$1"; }
put() {
  local status
  status=$(curl -fsS --max-time 30 -o /dev/null -w '%{http_code}' -X PUT \
    -H 'X-Player: conductor' -H 'Content-Type: text/plain' --data-binary "@$1" \
    "$origin/api/v2/$graph") && [[ $status == 200 ]]
}

if [[ -z $source_name ]]; then
  curl -fsS --max-time 30 "$origin/list/$dataset/" >"$temporary/list"
  source_name=$(jq -er '
    map(select(type == "string") | capture("^rd-measure-(?<release>[0-9]+)\\.tsv$")
        | .release |= tonumber | select(.release >= 640))
    | max_by(.release) | select(. != null) | "rd-measure-\(.release).tsv"
  ' "$temporary/list") || exit 2
fi
[[ $source_name =~ ^rd-measure-[0-9]+\.tsv$ ]] || exit 2
get "$dataset/$source_name" >"$temporary/source"
get "$graph" >"$temporary/previous"
awk -F '\t' '
  NR == 1 {
    if ($1 != "commit" || $2 != "source" || $3 != "target" || $4 != "fps" ||
        $5 != "avg_fps" || $7 != "fps_1pct_low" || $13 != "status") invalid = 1
    next
  }
  $13 == "621-verified" { restored++; next }
  $13 ~ /^failed:/ { if ($13 !~ /^failed:performance-gate:/) invalid = 1; next }
  $13 ~ /^frame-/ {
    if (!(($2 == "ubuntu" && $3 == "desktop-h-preview") ||
          ($2 == "desktop-h-preview" && $3 == "ubuntu")) ||
        $4 !~ /^(30|60|120)$/ || $5 !~ /^[0-9]+(\.[0-9]+)?$/ ||
        $7 !~ /^[0-9]+(\.[0-9]+)?$/ ||
        $13 !~ /^frame-(pass|fail):target-[1-9][0-9]*$/ ||
        seen[$2, $4]++) invalid = 1
    split($13, target, "-")
    if ($5 >= 0.9 * target[3]) passes++
    if ($4 == 60 && (++sixty == 1 || $7 + 0 < low)) low = $7 + 0
    count++
  }
  END {
    if (invalid || count != 6 || sixty != 2 || restored != 1) exit 2
    printf "%.3f\t%d\n", low, passes
  }
' "$temporary/source" >"$temporary/metrics"
IFS=$'\t' read -r low passes <"$temporary/metrics"
jq -n --argjson low "$low" --argjson passes "$passes" '
  {type:"desktop-measurement", metrics:{
    "원격데스크톱 60 모드 1% low 최솟값": $low,
    "원격데스크톱 양방향 6 모드 평균 fps 90% 통과": $passes
  }}' >"$temporary/tree"
jq -e '
  .type == "desktop-measurement" and (.metrics | length == 2) and
  (.metrics["원격데스크톱 60 모드 1% low 최솟값"] | type == "number" and . >= 0) and
  (.metrics["원격데스크톱 양방향 6 모드 평균 fps 90% 통과"] |
    type == "number" and . >= 0 and . <= 6 and . == floor)
' "$temporary/tree" >/dev/null || exit 2
jq -r '.metrics | to_entries[] | [.key, .value] | @tsv' "$temporary/tree" >"$temporary/rows"
awk -F '\t' 'BEGIN { OFS = FS }
  NR == FNR { replacement[$1] = $2; next }
  $2 in replacement { $4 = replacement[$2]; seen[$2]++ }
  { print }
  END { for (item in replacement) if (seen[item] != 1) exit 2 }
' "$temporary/rows" "$temporary/previous" >"$temporary/next"

if cmp -s "$temporary/previous" "$temporary/next"; then exit 0; fi
get "$graph" >"$temporary/current"
cmp -s "$temporary/previous" "$temporary/current" || exit 1
if put "$temporary/next" && get "$graph" >"$temporary/readback" &&
   cmp -s "$temporary/next" "$temporary/readback"; then
  exit 0
fi
# Restore only our exact write. A different current body may be a newer
# update by another writer and must be preserved.
if get "$graph" >"$temporary/current" && cmp -s "$temporary/next" "$temporary/current"; then
  put "$temporary/previous" && get "$graph" >"$temporary/readback" &&
    cmp -s "$temporary/previous" "$temporary/readback"
fi
exit 1
