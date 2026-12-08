#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/bin:/bin
origin=${VPN_MEMORY_ORIGIN:-http://memory.hoya.svc.ops.openark}
base=memory/live/conductor
dataset=$base/files/20261207-conductor-vpn-paths
graph=$base/graphs.tsv
history=$base/graphs.hist.tsv
source_name=${1:-}
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
exec 9>"${TMPDIR:-/tmp}/conductor-rd-graphs.lock"
flock -n 9
get() { curl -fsS --max-time 30 "$origin/raw/$1"; }
get_list() { curl -fsS --max-time 30 "$origin/$1"; }
put() {
  local status
  status=$(curl -fsS --max-time 30 -o /dev/null -w '%{http_code}' -X PUT \
    -H 'X-Player: conductor' -H 'Content-Type: text/plain' --data-binary "@$1" "$origin/api/v2/$2")
  [[ $status == 200 ]]
}
log_skip() { printf '%s\n' "$(TZ=Asia/Seoul date '+%Y-%m-%d %H:%M:%S KST') skipped $1: $2" >&2; }
if [[ -z $source_name ]]; then
  get_list "list/$dataset/" >"$temporary/list"
  source_name=$(jq -r 'map(select(type == "string" and test("^(rd-measure-[0-9]+|rd-loopback-[0-9]+|gate-[0-9]+)\\.tsv$"))) | sort | last // empty' "$temporary/list")
fi
case "$source_name" in rd-measure-*.tsv|rd-loopback-*.tsv|gate-*.tsv) ;; *) log_skip "$source_name" "unsupported filename"; exit 0 ;; esac
get "$dataset/$source_name" >"$temporary/source" || { log_skip "$source_name" "read failed"; exit 0; }
get "$graph" >"$temporary/previous"
awk -F '\t' -v source="$source_name" '
function number(v) { return v ~ /^-?[0-9]+(\.[0-9]+)?$/ }
NR == 1 { for (i = 1; i <= NF; i++) head[$i] = i; next }
source ~ /^rd-loopback-/ {
  if (!number($(head["mode_fps"])) || !number($(head["display_fps"]))) next
  mode=$(head["mode_fps"])+0; fps=$(head["display_fps"])+0
  if (mode == 60 && (!seen60 || fps < low)) { low=fps; seen60=1 }; if (fps >= mode*0.9) pass++; count++; next
}
source ~ /^rd-measure-/ {
  if ($(head["source"]) == $(head["target"]) || $(head["status"]) == "failed:measure-local") next
  if ($(head["status"]) !~ /^frame-(pass|fail):target-[0-9]+$/ || !number($(head["avg_fps"])) || !number($(head["fps_1pct_low"]))) next
  mode=$(head["fps"])+0; avg=$(head["avg_fps"])+0
  if (mode == 60 && (!seen60 || $(head["fps_1pct_low"])+0 < low)) { low=$(head["fps_1pct_low"])+0; seen60=1 }
  split($(head["status"]), target, "-"); if (avg >= target[3]*0.9) pass++; count++; next
}
source ~ /^gate-/ { if (head["fps_60"] && $(head["fps_60"]) == "pass") pass++; next }
END { if ((source ~ /^rd-(measure|loopback)-/ && seen60 && count) || (source ~ /^gate-/ && pass)) { printf "원격데스크톱 60 모드 1%% low 최솟값\t%.3f\n원격데스크톱 양방향 6 모드 평균 fps 90%% 통과\t%d\n", low, pass } else exit 3 }
' "$temporary/source" >"$temporary/rows" || { log_skip "$source_name" "unknown or incomplete columns"; exit 0; }
jq -Rn '[inputs | split("\t") | {key: .[0], value: (.[1] | tonumber)}] | from_entries | {type:"remote-desktop", metrics: .}' <"$temporary/rows" >"$temporary/tree"
jq -e '.type == "remote-desktop" and (.metrics | type == "object")' "$temporary/tree" >/dev/null
awk -F '\t' 'BEGIN { OFS=FS } NR==FNR { replacement[$1]=$2; next } $2 in replacement { $4=replacement[$2]; seen[$2]++ } { print } END { for (item in replacement) if (seen[item] != 1) exit 2 }' "$temporary/rows" "$temporary/previous" >"$temporary/next"
if cmp -s "$temporary/previous" "$temporary/next"; then exit 0; fi
get "$graph" >"$temporary/current"; cmp -s "$temporary/previous" "$temporary/current"
put "$temporary/next" "$graph"; get "$graph" >"$temporary/readback"; cmp -s "$temporary/next" "$temporary/readback"
now=$(TZ=Asia/Seoul date '+%Y-%m-%d %H:%M KST')
get "$history" >"$temporary/old-history"
awk -v now="$now" -v graph_name="최적화" -F '\t' -v OFS='\t' 'NR==FNR { start[$2]=$3; goal[$2]=$5; unit[$2]=$6; next } { print now, graph_name, $1, start[$1], $2, goal[$1], unit[$1] }' "$temporary/previous" "$temporary/rows" >"$temporary/history-add"
cat "$temporary/old-history" "$temporary/history-add" >"$temporary/new-history"
put "$temporary/new-history" "$history"; get "$history" >"$temporary/history-readback"; cmp -s "$temporary/new-history" "$temporary/history-readback"
