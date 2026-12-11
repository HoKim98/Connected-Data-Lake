#!/bin/sh
for r in 1 2 3; do s=$(date +%s); echo "RUN $r load $(cut -d" " -f1 /proc/loadavg)"; timeout 200 sh /mnt/build/connected-data-lake/target/conductor/measure/ws-time-552w.sh; echo "RUN $r $(($(date +%s)-s)) s"; done
