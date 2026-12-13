#!/usr/bin/env bash
# Run the controller VPN owners against a local HTTP/STUN relay fixture.
# Arguments: controller lib test executable, writable evidence directory,
# four IPv4 /24 network prefixes in dotted three-octet form (two LANs,
# two transit links), and the two translated UDP ports.
# Set CONTROLLER_NAT_RELAY_DELAY and CONTROLLER_NAT_PROBE_SECONDS to exercise
# a relay and STUN server that start after the controllers.
# Set CONTROLLER_NAT_CHECK_REFRESH=1 to observe STUN after initial success.
# Set CONTROLLER_NAT_PUNCH_BLOCK_SECONDS to drop the initial direct punches.
# Set CONTROLLER_NAT_CHECK_IDLE_RECOVERY=1 to check expiry and recovery.
# Set CONTROLLER_NAT_KEEPALIVE to an interval longer than the idle recovery
# window to verify discovery renews a path before its next keepalive.
# Set CONTROLLER_NAT_LATE_MEMBER=1 to add one peer to an empty relay directory.
# Set CONTROLLER_NAT_MAPPING=destination for two destination-dependent NATs,
# or explicit for a destination-dependent NAT and an explicit UDP mapping.
# Run these modes separately from the timing and membership cases above.
set -euo pipefail

idle_recovery=${CONTROLLER_NAT_CHECK_IDLE_RECOVERY:-0}
keepalive=${CONTROLLER_NAT_KEEPALIVE:-0}
[[ $keepalive =~ ^(0|[1-9][0-9]{0,4})$ ]] && (( keepalive <= 65535 )) || exit 2
mapping=${CONTROLLER_NAT_MAPPING:-independent}
case "$mapping" in
    independent|destination|explicit) ;;
    *) printf 'Invalid CONTROLLER_NAT_MAPPING: %s\n' "$mapping" >&2; exit 2 ;;
esac
if [[ $mapping != independent && ( $idle_recovery != 0 ||
    ${CONTROLLER_NAT_RELAY_DELAY:-0} != 0 ||
    ${CONTROLLER_NAT_PUNCH_BLOCK_SECONDS:-0} != 0 ||
    ${CONTROLLER_NAT_LATE_MEMBER:-0} != 0 || ${CONTROLLER_NAT_CHECK_REFRESH:-0} != 0 ) ]]; then
    printf 'Run the mapping case separately from the timing and membership cases.\n' >&2
    exit 2
fi

if [[ ${1:-} != --isolated ]]; then
    if (( $# != 8 )); then
        printf 'Usage: %s TEST_BIN EVIDENCE LAN_A LAN_B TRANSIT_A TRANSIT_B UDP_A UDP_B\n' "$0" >&2
        exit 2
    fi
    test_bin=$(realpath "$1")
    evidence=$(realpath "$2")
    shift 2
    device_dir=$(mktemp -d)
    mkdir "$device_dir/net"
    cleanup_devices() {
        local device
        for device in net/tun null zero random urandom; do
            if [[ -e $device_dir/$device ]]; then sudo -n unlink "$device_dir/$device"; fi
        done
        rmdir "$device_dir/net" "$device_dir"
    }
    trap cleanup_devices EXIT
    sudo -n mknod -m 666 "$device_dir/net/tun" c 10 200
    sudo -n mknod -m 666 "$device_dir/null" c 1 3
    sudo -n mknod -m 666 "$device_dir/zero" c 1 5
    sudo -n mknod -m 666 "$device_dir/random" c 1 8
    sudo -n mknod -m 666 "$device_dir/urandom" c 1 9
    timeout_seconds=115
    if [[ $idle_recovery == 1 ]]; then timeout_seconds=180; fi
    timeout --kill-after=5s "${timeout_seconds}s" unshare --user --map-root-user --mount --net --pid --fork --kill-child \
        bash "$0" --isolated "$test_bin" "$evidence" "$device_dir" "$@"
    exit
fi
shift
test_bin=$1 evidence=$2 device_dir=$3 lan_a=$4 lan_b=$5 transit_a=$6 transit_b=$7 udp_a=$8 udp_b=$9
endpoint_a="$transit_a.2:$udp_a"
endpoint_b="$transit_b.2:$udp_b"
if [[ $mapping != independent ]]; then
    for port in "$udp_a" "$udp_b"; do
        if [[ ! $port =~ ^[1-9][0-9]{0,4}$ ]] || (( port >= 65535 )); then
            printf 'Mapping cases require translated UDP ports between 1 and 65534.\n' >&2
            exit 2
        fi
    done
    endpoint_a="$transit_a.2:$((udp_a + 1))"
fi
cd "$evidence"
mount -t tmpfs tmpfs /run
mount --bind "$device_dir" /dev
ip link set lo up
[[ $(cat /proc/sys/net/ipv4/ip_forward) == 1 ]] || sysctl -w net.ipv4.ip_forward=1

in_ns() { nsenter --net="/run/netns/$1" "${@:2}"; }

attach_router() {
    local side=$1 lan=$2 transit=$3 external_port=$4 peer_transit=$5
    local node="node-$side" nat="nat-$side" uplink="uplink-$side"
    ip netns add "$node"
    ip netns add "$nat"
    ip link add name "$uplink" type veth peer name public netns "$nat"
    ip link add name lan netns "$nat" type veth peer name private netns "$node"
    ip addr add "$transit.1/24" dev "$uplink"
    ip link set "$uplink" up
    in_ns "$nat" ip addr add "$transit.2/24" dev public
    in_ns "$nat" ip addr add "$lan.1/24" dev lan
    in_ns "$nat" ip link set public up
    in_ns "$nat" ip link set lan up
    in_ns "$nat" ip link set lo up
    in_ns "$nat" ip route add default via "$transit.1"
    [[ $(in_ns "$nat" cat /proc/sys/net/ipv4/ip_forward) == 1 ]] || in_ns "$nat" sysctl -w net.ipv4.ip_forward=1
    in_ns "$node" ip addr add "$lan.2/24" dev private
    in_ns "$node" ip link set private up
    in_ns "$node" ip link set lo up
    in_ns "$node" ip route add default via "$lan.1"
    in_ns "$nat" iptables -P FORWARD DROP
    # A punch without an outbound mapping must not create a local flow at
    # the router's public address. Established reverse NAT enters FORWARD.
    in_ns "$nat" iptables -A INPUT -i public -p udp -j DROP
    in_ns "$nat" iptables -A FORWARD -i lan -o public -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
    in_ns "$nat" iptables -A FORWARD -i public -o lan -m conntrack --ctstate ESTABLISHED -j ACCEPT
    # Only test control HTTP gets a TCP forward. UDP opens through outbound punches.
    in_ns "$nat" iptables -t nat -A PREROUTING -i public -p tcp --dport "$http_port" \
        -j DNAT --to-destination "$lan.2:$http_port"
    in_ns "$nat" iptables -A FORWARD -i public -o lan -p tcp --dport "$http_port" \
        -m conntrack --ctstate NEW -j ACCEPT
    # RFC 4787 §4.1: give STUN and peer-bound UDP different public ports.
    if [[ $mapping == destination || ( $mapping == explicit && $side == a ) ]]; then
        in_ns "$nat" iptables -t nat -A POSTROUTING -o public -p udp -d "$peer_transit.2" \
            -j SNAT --to-source "$transit.2:$((external_port + 1))"
    fi
    in_ns "$nat" iptables -t nat -A POSTROUTING -o public -p udp \
        -j SNAT --to-source "$transit.2:$external_port"
    in_ns "$nat" iptables -t nat -A POSTROUTING -o public -p tcp -j MASQUERADE
    # Prevent host candidates from bypassing either translator.
    iptables -A FORWARD -d "$lan.0/24" -j DROP
}

# Use the start of the namespace ephemeral-port range for the fixture listeners.
read -r http_port < /proc/sys/net/ipv4/ip_local_port_range
http_port=${http_port%%[[:space:]]*}
stun_port=$((http_port + 1))
attach_router a "$lan_a" "$transit_a" "$udp_a" "$transit_b"
attach_router b "$lan_b" "$transit_b" "$udp_b" "$transit_a"

punch_block_seconds=${CONTROLLER_NAT_PUNCH_BLOCK_SECONDS:-0}
[[ $punch_block_seconds =~ ^(0|[1-9][0-9]*)$ ]]
filter_punch() {
    iptables "$1" FORWARD -i uplink-a -o uplink-b -p udp --dport "$udp_b" -j DROP
    iptables "$1" FORWARD -i uplink-b -o uplink-a -p udp --dport "$udp_a" -j DROP
}
if (( punch_block_seconds > 0 )); then filter_punch -A; fi

relay="$transit_a.1:$http_port"
stun="$transit_a.1:$stun_port"
for side in a b; do
    mkdir -p "$side"
    tr -d '-' </proc/sys/kernel/random/uuid >"$side/machine-id"
    jq -n --arg listen "0.0.0.0:$http_port" --arg stun "$stun" --arg account "${evidence##*/}" \
        --argjson keepalive "$keepalive" '{role:"node",$listen,$stun,$account,$keepalive}' >"$side/config.json"
done
id_a=$(sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12})$/\1-\2-\3-\4-\5/' a/machine-id)
id_b=$(sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12})$/\1-\2-\3-\4-\5/' b/machine-id)
jq -n --arg listen "$relay" --arg stun "$stun" --arg directory "$evidence/directory.json" \
    '{role:"relay",$listen,$stun,$directory}' >relay.json
jq -n \
    --arg a "$id_a" --arg b "$id_b" --arg pa "$transit_a.2:$http_port" --arg pb "$transit_b.2:$http_port" \
    '{($a):$pa,($b):$pb}' >directory-full.json
late_member=${CONTROLLER_NAT_LATE_MEMBER:-0}
[[ $late_member == 0 || $late_member == 1 ]]
if [[ $late_member == 1 ]]; then
    printf '{}\n' >directory.json
else
    cp directory-full.json directory.json
fi

export CONTROLLER_NAT_RELAY="$relay"
case_name=vpn::nat_case::controller_nat
relay_delay=${CONTROLLER_NAT_RELAY_DELAY:-0}
probe_seconds=${CONTROLLER_NAT_PROBE_SECONDS:-12}
[[ $relay_delay =~ ^(0|[1-9][0-9]*)$ && $probe_seconds =~ ^[1-9][0-9]*$ ]]
start_relay() {
    CONTROLLER_NAT_CONFIG="$evidence/relay.json" "$test_bin" --exact "$case_name" --ignored --nocapture >relay.log 2>&1 &
    relay_pid=$!
}
if (( relay_delay == 0 )); then start_relay; fi
for side in a b; do
    (
        cd "$side"
        export CONTROLLER_NAT_CONFIG="$PWD/config.json"
        in_ns "node-$side" unshare --mount bash -ec '
            mount --bind "$PWD/machine-id" /etc/machine-id
            exec "$@"
        ' bash "$test_bin" --exact "$case_name" --ignored --nocapture
    ) >"$side/controller.log" 2>&1 &
done

state() { in_ns "node-$1" curl --noproxy '*' -fsS -H 'Connection: close' --max-time 1 "http://127.0.0.1:$http_port/v1/vpn/state"; }
for attempt in {1..15}; do
    if state a >a/before.json 2>/dev/null && state b >b/before.json 2>/dev/null; then break; fi
    sleep 1
done
a=$(jq -er .address a/before.json)
b=$(jq -er .address b/before.json)
[[ $a != "$b" ]]
if [[ $mapping == explicit ]]; then
    # Emulate the reachability of a PCP MAP (RFC 6887 §11). Read the
    # controller's private UDP port from state before installing the mapping.
    port_b=$(jq -er '.port | select(type == "number" and . > 0 and . <= 65535)' b/before.json)
    in_ns nat-b iptables -t nat -A PREROUTING -i public -p udp -d "$transit_b.2" --dport "$udp_b" \
        -j DNAT --to-destination "$lan_b.2:$port_b"
    in_ns nat-b iptables -A FORWARD -i public -o lan -p udp -d "$lan_b.2" --dport "$port_b" \
        -m conntrack --ctstate NEW -j ACCEPT
fi
direct() {
    jq -e --arg address "$2" --arg endpoint "$3" \
        'any(.peers[]; .address==$address and .connected and .path=="vpn_direct" and .endpoint==$endpoint and .via==null)' "$1"
}
if (( relay_delay > 0 )); then
    if in_ns node-a ping -n -c 1 -w 1 "$b" >a/without-relay.log; then exit 1; fi
    grep -F '1 packets transmitted, 0 received' a/without-relay.log
    sleep "$relay_delay"
    start_relay
    for attempt in {1..12}; do
        if curl --noproxy '*' -fsS --max-time 1 "http://$relay/remote" >relay-ready.json 2>/dev/null; then break; fi
        sleep 1
    done
    jq -e --argjson count "$((2 * (1 - late_member)))" 'type=="array" and length==$count' relay-ready.json
fi
if [[ $late_member == 1 ]]; then
    curl --noproxy '*' -fsS --max-time 2 "http://$relay/remote" >directory-before.json
    jq -e '. == []' directory-before.json
    jq -e 'all(.peers[]; .connected == false)' {a,b}/before.json
    jq --arg member "$id_b" 'del(.[$member])' directory-full.json >directory-next.json
    mv directory-next.json directory.json
    curl --noproxy '*' -fsS --max-time 2 "http://$relay/remote" >directory-one.json
    jq -e --arg a "$id_a" '. == [$a]' directory-one.json
    missing=$(curl --noproxy '*' -sS --max-time 2 -o /dev/null -w '%{http_code}' \
        "http://$relay/remote/$id_b/v1/vpn")
    [[ $missing == 404 ]]
    printf '%s\n' "$missing" >b/unlisted-http-status
    if (( punch_block_seconds == 0 )); then
        directory_wait=${CONTROLLER_NAT_DIRECTORY_WAIT:-40}
        [[ $directory_wait =~ ^[1-9][0-9]*$ ]]
        for ((attempt = 0; attempt < directory_wait; attempt++)); do
            state a >a/after-directory.json
            state b >b/after-directory.json
            if direct a/after-directory.json "$b" "$transit_b.2:$udp_b" >/dev/null &&
                direct b/after-directory.json "$a" "$transit_a.2:$udp_a" >/dev/null; then
                break
            fi
            sleep 1
        done
        (( attempt < directory_wait ))
    fi
    cp directory-full.json directory-next.json
    mv directory-next.json directory.json
    curl --noproxy '*' -fsS --max-time 2 "http://$relay/remote" >directory-after.json
    jq -e --arg a "$id_a" --arg b "$id_b" '. == ([$a,$b] | sort)' directory-after.json
fi
if (( punch_block_seconds > 0 )); then
    sleep "$punch_block_seconds"
    state a >a/blocked.json
    state b >b/blocked.json
    jq -e '.keepalive == 0 and any(.peers[]; .path == "down")' {a,b}/blocked.json
    iptables -nvxL FORWARD >blocked.tsv
    udp=$(getent protocols udp | awk '{print $2}')
    awk -v udp="$udp" '$3 == "DROP" && $4 == udp && $1 > 0 { dropped++ }
        END { exit !(dropped == 2) }' blocked.tsv
    filter_punch -D
    # Wait for recovery without sending any traffic through either TUN.
    for ((attempt = 0; attempt < probe_seconds; attempt++)); do
        state a >a/idle-after-unblock.json
        state b >b/idle-after-unblock.json
        if direct a/idle-after-unblock.json "$b" "$transit_b.2:$udp_b" >/dev/null &&
            direct b/idle-after-unblock.json "$a" "$transit_a.2:$udp_a" >/dev/null; then
            break
        fi
        sleep 1
    done
    (( attempt < probe_seconds ))
fi
if [[ $mapping == explicit ]]; then
    # The peer-reflexive port must be learned before the TUN sends ICMP.
    for ((attempt = 0; attempt < probe_seconds; attempt++)); do
        state a >a/pre-icmp.json
        state b >b/pre-icmp.json
        if direct a/pre-icmp.json "$b" "$endpoint_b" >/dev/null &&
            direct b/pre-icmp.json "$a" "$endpoint_a" >/dev/null; then
            break
        fi
        sleep 1
    done
    (( attempt < probe_seconds ))
fi
# Trigger both owners together, then check that each chose the translated port.
in_ns node-a ping -n -c 18 -i 0.5 -w "$probe_seconds" "$b" >a/warmup.log &
warm_a=$!
in_ns node-b ping -n -c 18 -i 0.5 -w "$probe_seconds" "$a" >b/warmup.log &
warm_b=$!
warm_status_a=0 warm_status_b=0
wait "$warm_a" || warm_status_a=$?
wait "$warm_b" || warm_status_b=$?
for side in a b; do
    in_ns "nat-$side" iptables -t nat -nvL >"$side/nat-counters"
    in_ns "nat-$side" iptables -nvL >"$side/filter-counters"
    in_ns "node-$side" ip -s link >"$side/links"
done
state a >a/direct.json
state b >b/direct.json
if [[ $mapping == destination ]]; then
    (( warm_status_a == 1 && warm_status_b == 1 ))
    udp=$(getent protocols udp | awk '{print $2}')
    for side in a b; do
        if [[ $side == a ]]; then peer=$b; else peer=$a; fi
        jq -e --arg peer "$peer" \
            'any(.peers[]; .address == $peer and (.connected | not) and .path == "down")' "$side/direct.json"
        grep -E '[1-9][0-9]* packets transmitted, 0 received' "$side/warmup.log"
        awk '$3 == "SNAT" && $1 > 0 { seen++ } END { exit !(seen == 2) }' "$side/nat-counters"
        awk -v udp="$udp" '$3 == "DROP" && $4 == udp && $1 > 0 { seen++ }
            END { exit !(seen == 1) }' "$side/filter-counters"
    done
    exit 0
fi
(( warm_status_a == 0 && warm_status_b == 0 ))
direct a/direct.json "$b" "$endpoint_b"
direct b/direct.json "$a" "$endpoint_a"
for side in a b; do
    if [[ $side == a ]]; then key=$id_a peer=$b; else key=$id_b peer=$a; fi
    curl --noproxy '*' -fsS --max-time 8 -H 'Content-Type: application/json' \
        --data-binary "\"$peer\"" "http://$relay/remote/$key/v1/vpn/echo" >"$side/echo.json"
    jq -e '.sent == 3 and .replies == 3' "$side/echo.json"
done
if [[ $idle_recovery == 1 ]]; then
    # Observe expiry and then renew the pair without sending TUN traffic.
    for ((attempt = 0; attempt < 125; attempt++)); do
        state a >a/idle.json
        state b >b/idle.json
        if [[ ! -s a/expired.json ]] &&
            jq -e --argjson keepalive "$keepalive" \
                '.keepalive == $keepalive and any(.peers[]; .path == "down")' a/idle.json >/dev/null; then
            cp a/idle.json a/expired.json
        fi
        if [[ ! -s b/expired.json ]] &&
            jq -e --argjson keepalive "$keepalive" \
                '.keepalive == $keepalive and any(.peers[]; .path == "down")' b/idle.json >/dev/null; then
            cp b/idle.json b/expired.json
        fi
        if [[ -s a/expired.json && -s b/expired.json ]] &&
            direct a/idle.json "$b" "$transit_b.2:$udp_b" >/dev/null &&
            direct b/idle.json "$a" "$transit_a.2:$udp_a" >/dev/null; then
            break
        fi
        sleep 1
    done
    (( attempt < 125 ))
fi
if [[ ${CONTROLLER_NAT_CHECK_REFRESH:-0} == 1 ]]; then
    for side in a b; do
        iptables -A INPUT -i "uplink-$side" -d "${stun%:*}" \
            -p udp --dport "$stun_port" -j ACCEPT
    done
    for attempt in {1..30}; do
        iptables -nvxL INPUT >stun-refresh.tsv
        if awk '$3 == "ACCEPT" && $1 > 0 { refreshed++ }
                END { exit !(refreshed == 2) }' stun-refresh.tsv; then
            break
        fi
        sleep 1
    done
    awk '$3 == "ACCEPT" && $1 > 0 { refreshed++ }
         END { exit !(refreshed == 2) }' stun-refresh.tsv
fi
kill -KILL "$relay_pid"
wait "$relay_pid" 2>/dev/null || [[ $? == 137 ]]
in_ns node-a ping -n -c 3 -w 5 "$b" >a/direct-icmp.log &
icmp_a=$!
in_ns node-b ping -n -c 3 -w 5 "$a" >b/direct-icmp.log &
icmp_b=$!
wait "$icmp_a"
wait "$icmp_b"
for side in a b; do
    grep -F '3 packets transmitted, 3 received' "$side/direct-icmp.log"
    in_ns "nat-$side" iptables -t nat -nvL >"$side/nat-counters"
    in_ns "nat-$side" iptables -nvL >"$side/filter-counters"
done
