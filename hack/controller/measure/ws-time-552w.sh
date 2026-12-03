#!/bin/sh
V=/mnt/build/connected-data-lake/target/controller-vm
timeout 90 ssh -f -N -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ExitOnForwardFailure=yes -i $V/ubuntu26.04-arm64/identity -p 22264 -L 127.0.0.1:17852:127.0.0.1:17832 controller@127.0.0.1
ss -ltn | grep -q 127.0.0.1:17832 || { echo NOTUNNEL; exit 1; }
w0=$(date +%s%N); for i in $(seq 1 60); do c=$(curl -s -o /dev/null -w "%{http_code}" -m 40 http://127.0.0.1:17852/v1/workspace); [ "$c" = 200 ] && break; sleep 1; done; echo "tunnel-ready 17852 $(( ($(date +%s%N)-w0)/1000000 )) ms (ssh login pam_motd in qemu VM, not controller)"
for p in 17852 17832; do for i in 1 2 3; do echo "port $p $(curl -s -o /dev/null -w "%{http_code} %{size_download} %{time_total}" -m 20 http://127.0.0.1:$p/v1/workspace)"; done; done
pkill -f "[L] 127.0.0.1:17852:127.0.0.1:17832"
for i in 1 2 3; do echo "telemetry 17832 $(curl -s -o /dev/null -w "%{http_code} %{size_download} %{time_total}" -m 20 http://127.0.0.1:17832/v1/telemetry)"; done
sh /mnt/build/connected-data-lake/target/conductor/measure/board-time.sh
pkill -f "[L] 127.0.0.1:17852:127.0.0.1:17832"
