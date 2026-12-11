#!/bin/sh
# lane 264: host 17832 = ssh forward to ubuntu26.04 VM (22260) controller; it was missing (NOTUNNEL at 573)
V=/mnt/build/connected-data-lake/target/controller-vm
D=/mnt/build/connected-data-lake/target/conductor/measure
stop() { for p in $(ps -eo pid,args | grep "[L] 127.0.0.1:$1:127.0.0.1:17832" | awk '{print $1}'); do kill $p; done; }
stop 17852
echo "START $(TZ=Asia/Seoul date '+%F %T KST')"
timeout 60 ssh -f -N -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -i $V/ubuntu26.04/identity -p 22260 -L 127.0.0.1:17832:127.0.0.1:17832 controller@127.0.0.1
ss -ltn | grep -q 127.0.0.1:17832 || { echo NOUBUNTUTUNNEL; exit 1; }
echo "VER $(curl -s -m 10 -D - -o /dev/null http://127.0.0.1:17832/v1/workspace | grep -i -E 'server|version' | tr -d '\r' | head -3 | tr '\n' ' ')"
echo "VERBODY $(curl -s -m 10 http://127.0.0.1:17832/v1/workspace | grep -o -i -E '"(version|release)"[^,}]{0,40}' | head -3 | tr '\n' ' ')"
sh $D/ws-time-554w-3runs.sh
stop 17852
stop 17832
echo "END $(TZ=Asia/Seoul date '+%F %T KST')"
