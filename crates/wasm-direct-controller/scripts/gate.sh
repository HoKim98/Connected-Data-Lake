#!/usr/bin/env bash
set -euo pipefail

# The fleet driver owns staging and verifies the running binary on every device.
# It accepts: preflight VERSION, switch VERSION ROUND, probe VERSION ROUND,
# stop-linux VERSION, start-linux VERSION, snapshot VERSION PHASE.
# Probe emits the fleet's nine-column Relay TSV. Stop and start verify
# service state. Snapshot checks VPN state and emits phase/device/state TSV
# for the five observers.
if [[ $# != 1 || ! $1 =~ ^[0-9]+$ || $1 != 633 ]]; then
  printf 'Usage: GATE_DRIVER=/path/to/driver GATE_RESULTS=/new/dir %s VERSION\n' "$0" >&2
  exit 2
fi
candidate=$1
driver=${GATE_DRIVER:-$(cd "$(dirname "$0")" && pwd)/gate633-driver}
results=${GATE_RESULTS:?set GATE_RESULTS to a new output directory}
[[ -x $driver ]]
umask 077
mkdir -- "$results"

capture_screens() {
  local capture=${GATE_CAPTURE_COMMAND:-}
  [[ -n $capture ]] || return 0
  "$capture" "$candidate" "$results" 1920x1080
  "$capture" "$candidate" "$results" 1366x768
}

lanes_origin=${GATE_MEMORY_ORIGIN:-}
heartbeat_pid=
if [[ -n $lanes_origin ]]; then
  lane=${GATE_LANE:?set GATE_LANE to the background lane number}
  master_at=${GATE_MASTER_AT:?set GATE_MASTER_AT to the master command time}
  [[ $lane =~ ^[0-9]+$ && $master_at =~ ^[0-9TZ:-]+$ ]]
  lanes_path=memory/live/conductor/lanes.md
fi

write_lane() {
  local mode=$1 current rows count row
  current=$(curl -fsS --max-time 15 "$lanes_origin/raw/$lanes_path") || return
  rows=$(awk -F '|' -v lane="$lane" '
    $2 ~ /^ *[0-9]+ *$/ && $2+0 != lane && $NF=="" &&
      $(NF-1) ~ /^ *진행 *$/ {print}
  ' <<<"$current")
  if [[ $mode == active ]]; then
    row="| $lane | 배경 셸 | $candidate 게이트 · master $master_at · PID $$ | $master_at | 진행 |"
    rows=${rows:+"$rows"$'\n'}$row
  fi
  count=$(awk 'NF {n++} END {print n+0}' <<<"$rows")
  curl -fsS --max-time 15 -X PUT -H 'X-Player: conductor' --data-binary @- \
    "$lanes_origin/api/v2/$lanes_path" >/dev/null <<BODY
상태: 진행 차선 ${count}개 · master $master_at 일 차선 · 갱신 $(date -u +%FT%TZ)

| 차선 | 엔진 | master 일 | master 명령 시각 | 상태 |
| --- | --- | --- | --- | --- |
$rows
BODY
}

heartbeat() {
  local timer
  trap 'kill "$timer" 2>/dev/null || true; exit' TERM
  while true; do
    sleep 1200 &
    timer=$!
    wait "$timer"
    write_lane active || printf 'Lane refresh failed\n' >&2
  done
}

restore_needed=0
linux_stopped=0
cleanup() {
  local status=$?
  trap - EXIT
  if (( linux_stopped )); then
    if ! "$driver" start-linux "$candidate" >"$results/linux-restart.tsv"; then
      printf 'Linux controller restart failed\n' >&2
      status=1
    fi
  fi
  if (( restore_needed )); then
    if ! "$driver" switch 621 rollback >"$results/rollback.tsv"; then
      printf '621 rollback failed\n' >&2
      status=1
    fi
  fi
  if [[ -n $heartbeat_pid ]]; then
    kill "$heartbeat_pid" 2>/dev/null || true
    wait "$heartbeat_pid" 2>/dev/null || true
    write_lane finished || status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ -n $lanes_origin ]]; then
  write_lane active
  heartbeat &
  heartbeat_pid=$!
fi

"$driver" preflight "$candidate" >"$results/preflight.tsv"
for round in 1 2 3; do
  for version in 621 "$candidate"; do
    restore_needed=1
    "$driver" switch "$version" "$round" >"$results/switch-$version-$round.tsv"
    if [[ $version == 621 ]]; then
      restore_needed=0
    fi
    "$driver" probe "$version" "$round" >"$results/probe-$version-$round.tsv"
  done
done

for version in 621 "$candidate"; do
  awk -F '\t' -v version="$version" '
    NF != 9 || $2 != version || $3 !~ /^[1-3]$/ || $4 == "" ||
      $5 !~ /^[0-9][0-9][0-9]$/ || $9 !~ /^[0-9][0-9][0-9]$/ {bad=1}
    {
      if (++seen[$3,$4] != 1) bad=1
      devices[$4]=1
      count[$3]++
      total+=($5==200)+($9==200)
    }
    END {
      for (device in devices)
        for (round=1; round<=3; round++)
          if (!seen[round,device]) bad=1
      if (bad || NR!=18 || count[1]!=6 || count[2]!=6 || count[3]!=6) exit 1
      print total
    }' "$results"/probe-"$version"-[123].tsv >"$results/relay-$version.total"
done
diff -u \
  <(cut -f4 "$results/probe-621-1.tsv" | sort) \
  <(cut -f4 "$results/probe-$candidate-1.tsv" | sort)

offline=fail
if "$driver" snapshot "$candidate" before >"$results/offline.tsv"; then
  linux_stopped=1
  "$driver" stop-linux "$candidate" >"$results/linux-stop.tsv"
  sleep 120
  stopped_sample=0
  "$driver" snapshot "$candidate" stopped-120 >>"$results/offline.tsv" || stopped_sample=$?
  "$driver" start-linux "$candidate" >"$results/linux-restart.tsv"
  linux_stopped=0
  if (( stopped_sample == 0 )); then
    "$driver" snapshot "$candidate" restored >>"$results/offline.tsv" || stopped_sample=$?
  fi
else
  stopped_sample=1
fi

if (( stopped_sample == 0 )) &&
  awk -F '\t' '
    NF!=3 || $2=="" || ++seen[$1,$2]!=1 {bad=1}
    $1=="before" && $3=="online" {devices[$2]=1; before++}
    $1=="stopped-120" && $3=="offline" {stopped++}
    $1=="restored" && $3=="online" {restored++}
    END {
      for (device in devices)
        if (!seen["stopped-120",device] || !seen["restored",device]) bad=1
      exit !(NR==15 && !bad && before==5 && stopped==5 && restored==5)
    }' "$results/offline.tsv"; then
  offline=pass
fi

# The capture driver stores both required resolutions in the result directory.
# A person must inspect the resulting images; this script never fabricates that judgment.
capture_screens || offline=fail

baseline=$(<"$results/relay-621.total")
challenger=$(<"$results/relay-$candidate.total")
decision=retain_621
if [[ $offline == pass ]] && (( baseline > 0 && challenger >= baseline )); then
  decision=eligible_for_visual_review
fi

# Leave the fleet on 621 until a human checks both console resolutions.
"$driver" switch 621 final >"$results/rollback.tsv"
restore_needed=0
{
  printf 'decision\trelay_621\trelay_%s\toffline\n' "$candidate"
  printf '%s\t%s\t%s\t%s\n' "$decision" "$baseline" "$challenger" "$offline"
} >"$results/$candidate-gate.tsv"

if [[ -n ${GATE_MEMORY_ORIGIN:-} ]]; then
  curl -fsS --max-time 15 -X PUT -H 'X-Player: conductor' \
    --data-binary @"$results/$candidate-gate.tsv" \
    "$GATE_MEMORY_ORIGIN/api/v2/benchmark/$candidate-gate.tsv" >/dev/null
  if [[ $decision == eligible_for_visual_review ]]; then
    printf 'SCREEN REVIEW PENDING\t1920x1080\t1366x768\n' >"$results/screen-review.pending"
  fi
fi

# Keep the final gate record in MEMORY; local result directories are disposable.
if [[ -n ${GATE_MEMORY_ORIGIN:-} ]]; then
  curl -fsS --max-time 15 -X PUT -H 'X-Player: conductor' \
    --data-binary @"$results/$candidate-gate.tsv" \
    "$GATE_MEMORY_ORIGIN/api/v2/files/gate633.txt" >/dev/null
fi
