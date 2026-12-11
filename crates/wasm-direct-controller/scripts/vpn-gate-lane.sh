#!/usr/bin/env bash
set -euo pipefail
master=${VPN_GATE_MASTER:-2026-12-07T07:34:15Z}
lane=${VPN_GATE_LANE:-552}
# The MEMORY origin comes from site.sh.
. "$(git rev-parse --show-toplevel)/hack/controller/measure/site.sh"
memory=$CDL_MEMORY_ORIGIN
path=memory/live/conductor/lanes.md
job=${VPN_GATE_JOB_PID:-$$}
[[ $job =~ ^[1-9][0-9]*$ ]]
update_lane() {
  local count=$1
  {
    printf '상태: 진행 차선 %s개 · master %s 일 차선 · 갱신 %s\n\n' "$count" "$master" "$(date -u +%FT%TZ)"
    printf '| 차선 | 엔진 | master 일 | master 명령 시각 | 상태 |\n| --- | --- | --- | --- | --- |\n'
    if (( count )); then
      printf '| %s | 배경 셸 | VPN 컨트롤러 검증 · master %s · PID %s | %s | 진행 |\n' "$lane" "$master" "$job" "$master"
    fi
  } | curl -fsS --max-time 15 -X PUT -H 'X-Player: conductor' --data-binary @- "$memory/api/v2/$path" >/dev/null
}
update_lane 1
(
  trap 'kill "$timer" 2>/dev/null || true; exit' TERM
  while :; do
    sleep 1200 &
    timer=$!
    wait "$timer"
    update_lane 1 || printf 'Lane refresh failed\n' >&2
  done
) &
heartbeat=$!
trap 'kill "$heartbeat" 2>/dev/null || true; wait "$heartbeat" || true; update_lane 0' EXIT
"$@"
