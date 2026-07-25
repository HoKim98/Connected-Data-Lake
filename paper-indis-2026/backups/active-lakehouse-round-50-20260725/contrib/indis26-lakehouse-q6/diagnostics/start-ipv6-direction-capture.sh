#!/bin/sh
set -eu

mode=${1:-}

if [ "$mode" = run ]; then
    capture_dir=$2
    duration_seconds=$3

    printf 'started_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$capture_dir/capture-state.txt"
    printf 'started_uptime=%s\n' "$(cut -d' ' -f1 /proc/uptime)" >> "$capture_dir/capture-state.txt"
    printf 'duration_seconds=%s\n' "$duration_seconds" >> "$capture_dir/capture-state.txt"
    printf 'ifindex=%s\n' "$(cat /sys/class/net/eth0/ifindex)" >> "$capture_dir/capture-state.txt"
    printf 'mac=%s\n' "$(cat /sys/class/net/eth0/address)" >> "$capture_dir/capture-state.txt"
    ip -details link show dev eth0 > "$capture_dir/eth0-link.txt"
    ip -6 address show dev eth0 > "$capture_dir/eth0-ipv6-address.txt"
    ip -6 route show table all > "$capture_dir/ipv6-routes.txt"
    cat /proc/net/if_inet6 > "$capture_dir/proc-net-if_inet6.txt"
    for key in disable_ipv6 accept_ra autoconf router_solicitations forwarding; do
        value=$(cat "/proc/sys/net/ipv6/conf/eth0/$key")
        printf 'net.ipv6.conf.eth0.%s=%s\n' "$key" "$value"
    done > "$capture_dir/ipv6-sysctls.txt"

    tcpdump -i eth0 -p -nn -U -s 0 -Q in \
        -w "$capture_dir/ipv6-in.pcap" 'ether proto 0x86dd' \
        > "$capture_dir/tcpdump-in.stdout" \
        2> "$capture_dir/tcpdump-in.stderr" &
    in_pid=$!
    tcpdump -i eth0 -p -nn -U -s 0 -Q out \
        -w "$capture_dir/ipv6-out.pcap" 'ether proto 0x86dd' \
        > "$capture_dir/tcpdump-out.stdout" \
        2> "$capture_dir/tcpdump-out.stderr" &
    out_pid=$!
    printf 'in_pid=%s\nout_pid=%s\n' "$in_pid" "$out_pid" >> "$capture_dir/capture-state.txt"

    sleep 1
    kill -0 "$in_pid"
    kill -0 "$out_pid"
    : > "$capture_dir/ready"

    sleep "$duration_seconds"
    kill -INT "$in_pid" "$out_pid"
    in_status=0
    out_status=0
    wait "$in_pid" || in_status=$?
    wait "$out_pid" || out_status=$?
    printf 'in_status=%s\nout_status=%s\n' "$in_status" "$out_status" >> "$capture_dir/capture-state.txt"
    printf 'completed_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$capture_dir/capture-state.txt"
    printf 'completed_uptime=%s\n' "$(cut -d' ' -f1 /proc/uptime)" >> "$capture_dir/capture-state.txt"
    if [ "$in_status" -ne 0 ] || [ "$out_status" -ne 0 ]; then
        exit 1
    fi
    : > "$capture_dir/complete"
    exit 0
fi

if [ "$mode" != start ] || [ "$#" -ne 3 ]; then
    echo 'usage: start-ipv6-direction-capture.sh start CAPTURE_DIR DURATION_SECONDS' >&2
    exit 64
fi

capture_dir=$2
duration_seconds=$3
case "$capture_dir" in
    /capture/r37-v6diag-*) ;;
    *) echo 'capture directory is outside the registered diagnostic prefix' >&2; exit 64 ;;
esac
case "$duration_seconds" in
    ''|*[!0-9]*) echo 'duration must be an integer number of seconds' >&2; exit 64 ;;
esac
if [ "$duration_seconds" -lt 60 ] || [ "$duration_seconds" -gt 3600 ]; then
    echo 'duration must be between 60 and 3600 seconds' >&2
    exit 64
fi

umask 077
mkdir "$capture_dir"
script_path=$(readlink -f "$0")
nohup /bin/sh "$script_path" run "$capture_dir" "$duration_seconds" \
    > "$capture_dir/supervisor.stdout" \
    2> "$capture_dir/supervisor.stderr" \
    < /dev/null &
supervisor_pid=$!
printf '%s\n' "$supervisor_pid" > "$capture_dir/supervisor.pid"

attempt=0
while [ "$attempt" -lt 50 ]; do
    if [ -f "$capture_dir/ready" ]; then
        printf 'capture_supervisor_pid=%s\n' "$supervisor_pid"
        exit 0
    fi
    if ! kill -0 "$supervisor_pid" 2>/dev/null; then
        echo 'capture supervisor exited before readiness' >&2
        cat "$capture_dir/supervisor.stderr" >&2
        exit 1
    fi
    attempt=$((attempt + 1))
    sleep 1
done

echo 'capture supervisor did not become ready' >&2
exit 1
