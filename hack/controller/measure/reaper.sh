#!/bin/sh
# Reap stale measurement children (websocat, forwarding ssh tunnels) and the
# scratch directories they leave, so a measurement flow that died without its
# own cleanup does not pile memory and disk in the session pod.
set -u
log=${CDL_REAPER_LOG:-/tmp/conductor-reaper.log}
age_s=7200
while :; do
  now=$(date +%s)
  # Processes older than age_s whose command names our measurement scratch.
  for pid in $(ps -eo pid=,etimes=,args= | awk -v a="$age_s" '
      $2+0>a && /\/tmp\/(conductor|lane)/ && (/websocat/ || /ssh .*-L 127\.0\.0\.1/) {print $1}'); do
    kill "$pid" 2>/dev/null
  done
  sleep 2
  for pid in $(ps -eo pid=,etimes=,args= | awk -v a="$age_s" '
      $2+0>a && /\/tmp\/(conductor|lane)/ && (/websocat/ || /ssh .*-L 127\.0\.0\.1/) {print $1}'); do
    kill -9 "$pid" 2>/dev/null
  done
  # Scratch dirs older than age_s and not held by any live process.
  keep=$(ps -eo args= | grep -oE '/tmp/(conductor|lane)[A-Za-z0-9._-]+' | sort -u)
  for d in /tmp/conductor[0-9]* /tmp/conductor-* /tmp/lane[0-9]* /tmp/lane-*; do
    [ -e "$d" ] || continue
    case " $keep " in *" $d "*) continue;; esac
    [ "$(( now - $(stat -c %Y "$d" 2>/dev/null || echo "$now") ))" -gt "$age_s" ] && rm -rf "$d"
  done
  printf '%s reaped; /tmp=%s\n' "$(TZ=Asia/Seoul date '+%F %H:%M')" "$(du -sh /tmp 2>/dev/null | cut -f1)" >> "$log"
  sleep 3600
done
