#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/bin:/bin
# The MEMORY origin comes from the pod (MEMORY_SERVICE_HOST) as site.sh reads it.
origin=${VPN_MEMORY_ORIGIN:-${CDL_MEMORY_ORIGIN:-http://${MEMORY_SERVICE_HOST:?}:${MEMORY_SERVICE_PORT:?}}}
base=memory/live/conductor
dataset=$base/files/20261208-conductor-remote-desktop
graph=$base/graphs.tsv
source_name=modes-621.tsv
[[ $# == 0 ]]
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
exec 9>"${TMPDIR:-/tmp}/conductor-rd-graphs.lock"
flock -n 9
get() { curl -fsS --max-time 30 "$origin/raw/$1"; }
put() {
  local status
  status=$(curl -fsS --max-time 30 -o /dev/null -w '%{http_code}' -X PUT \
    -H 'X-Player: conductor' -H 'Content-Type: text/plain' --data-binary "@$1" "$origin/api/v2/$2")
  [[ $status == 200 ]]
}
trap 'printf "%s conductor-rd-graphs failed at line %s\n" "$(TZ=Asia/Seoul date "+%Y-%m-%d %H:%M:%S KST")" "$LINENO" >&2' ERR
get "$dataset/$source_name" >"$temporary/source"
awk -F '\t' '
function number(v) { return v ~ /^[0-9]+(\.[0-9]+)?$/ }
NR == 1 {
  if ($1 != "release" || $2 != "viewer" || $3 != "target" || $4 != "selection" ||
      $5 != "http_upgrade" || $7 != "avg_arrival_fps" || $8 != "arrival_fps_1pct_low") exit 2
  next
}
($2 == "Windows" && $3 == "Ubuntu") || ($2 == "Ubuntu" && $3 == "Windows") {
  if ($1 != "621") exit 2
  if ($4 == "기본 1920×1080" && $5 == 101 && number($8)) {
    if (++defaults[$2] != 1) exit 2
    if (!seen || $8 + 0 < low) low = $8 + 0
    seen = 1
    next
  }
  if ($4 !~ /^(30|60|120)$/) next
  if (++modes[$2, $4] != 1) exit 2
  if ($5 == 400) next
  if ($5 != 101 || !number($7) || !number($8)) exit 2
  if ($7 >= $4 * 0.9) pass++
}
END {
  if (defaults["Windows"] != 1 || defaults["Ubuntu"] != 1 ||
      length(modes) != 6) exit 2
  printf "원격데스크톱 60 모드 1%% low 최솟값\t%.3f\n원격데스크톱 양방향 6 모드 평균 fps 90%% 통과\t%d\n", low, pass
}
' "$temporary/source" >"$temporary/rows"
get "$graph" >"$temporary/previous"
awk -F '\t' '
BEGIN { OFS=FS }
NR==FNR { replacement[$1]=$2; next }
$2 in replacement { $4=replacement[$2]; seen[$2]++ }
{ print }
END { for (item in replacement) if (seen[item] != 1) exit 2 }
' "$temporary/rows" "$temporary/previous" >"$temporary/next"
if cmp -s "$temporary/previous" "$temporary/next"; then exit 0; fi

backup="$dataset/graphs-before-$(TZ=Asia/Seoul date '+%Y%m%dT%H%M%S%N%z').tsv"
put "$temporary/previous" "$backup"
get "$backup" >"$temporary/backup"
cmp -s "$temporary/previous" "$temporary/backup"
get "$graph" >"$temporary/current"
cmp -s "$temporary/previous" "$temporary/current"
put "$temporary/next" "$graph"
get "$graph" >"$temporary/readback"
cmp -s "$temporary/next" "$temporary/readback"
