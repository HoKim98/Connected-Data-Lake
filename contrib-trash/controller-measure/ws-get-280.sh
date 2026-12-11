#!/bin/sh
# lane 280: direct GET /v1/workspace per VM through its own ssh tunnel, timed after tunnel is ready
V=/mnt/build/connected-data-lake/target/controller-vm
echo "START $(TZ=Asia/Seoul date '+%F %T KST')"
for row in "ubuntu 17861 ubuntu26.04 22260" "ubuntu-arm64 17862 ubuntu26.04-arm64 22264" "macos 17863 macos15 22262" "windows 17864 windows11 22261" "windows-arm64 17865 windows11-arm64 22263"; do
  set -- $row
  timeout 120 ssh -f -N -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ExitOnForwardFailure=yes -i $V/$3/identity -p $4 -L 127.0.0.1:$2:127.0.0.1:17832 controller@127.0.0.1 || echo "$1 NOTUNNEL"
  w0=$(date +%s%N); c=000
  for i in $(seq 1 90); do c=$(curl -s -o /dev/null -w "%{http_code}" -m 40 http://127.0.0.1:$2/v1/workspace); [ "$c" = 200 ] && break; sleep 1; done
  echo "$1 tunnel-ready $(( ($(date +%s%N)-w0)/1000000 )) ms code $c"
  for i in 1 2 3; do echo "$1 GET $(curl -s -o /dev/null -w '%{http_code} %{time_total}' -m 20 http://127.0.0.1:$2/v1/workspace)"; done
  pkill -f "[L] 127.0.0.1:$2:127.0.0.1:17832"
done
echo "END $(TZ=Asia/Seoul date '+%F %T KST')"
