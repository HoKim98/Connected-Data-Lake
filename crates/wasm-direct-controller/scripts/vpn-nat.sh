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
# CONTROLLER_NAT_WSS_LAUNCHER starts an isolated relay with TLS. See README.
# CONTROLLER_NAT_PREDECESSOR_BINARY uses a prior executable for the SHA update.
# CONTROLLER_NAT_UPDATE_FIRST=1 checks delivery while WSS registration returns 404.
# CONTROLLER_NAT_SOAK_SECONDS and CONTROLLER_NAT_SOAK_CONNECTIONS enable sustained
# local HTTP and relay traffic against two full controller executables.
set -euo pipefail

idle_recovery=${CONTROLLER_NAT_CHECK_IDLE_RECOVERY:-0}
keepalive=${CONTROLLER_NAT_KEEPALIVE:-0}
wss_launcher=${CONTROLLER_NAT_WSS_LAUNCHER:-}
wss_host=${CONTROLLER_NAT_WSS_HOST:-}
update_binary=${CONTROLLER_NAT_UPDATE_BINARY:-}
predecessor_binary=${CONTROLLER_NAT_PREDECESSOR_BINARY:-}
update_first=${CONTROLLER_NAT_UPDATE_FIRST:-0}
soak_seconds=${CONTROLLER_NAT_SOAK_SECONDS:-0}
soak_connections=${CONTROLLER_NAT_SOAK_CONNECTIONS:-0}
[[ $soak_seconds =~ ^(0|[1-9][0-9]{0,5})$ &&
   $soak_connections =~ ^(0|[1-9][0-9]{0,2})$ ]]
if (( soak_seconds > 0 )); then
    [[ -n $update_binary ]] && (( soak_connections > 0 ))
fi
if [[ -n $wss_launcher ]]; then
    [[ -x $wss_launcher && $wss_launcher = /* && $wss_host =~ ^[A-Za-z0-9.-]+$ ]]
    [[ ${CONTROLLER_NAT_MAPPING:-independent} == explicit ]]
fi
if [[ -n $update_binary ]]; then
    [[ -n $wss_launcher && $update_binary = /* && -x $update_binary ]]
fi
if [[ -n $predecessor_binary ]]; then
    [[ -n $update_binary && $predecessor_binary = /* && -x $predecessor_binary ]]
fi
case "$update_first" in
    0) ;;
    1) [[ -n $predecessor_binary ]] ;;
    *) exit 2 ;;
esac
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
    if [[ -n $wss_launcher ]]; then timeout_seconds=570; fi
    timeout_seconds=$((timeout_seconds + soak_seconds))
    pid_options=(--pid --fork --kill-child)
    # The Linux updater discovers its predecessor through procfs. Keep
    # procfs and getpid() in the same PID namespace on the update case.
    if [[ -n $update_binary ]]; then pid_options=(); fi
    timeout --kill-after=5s "${timeout_seconds}s" unshare --user --map-root-user --mount --net "${pid_options[@]}" \
        bash "$0" --isolated "$test_bin" "$evidence" "$device_dir" "$@"
    exit
fi
shift
script_dir=$(dirname "$(realpath "$0")")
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

attach_node() {
    local name=$1 side=$2 lan_address=$3
    local node="node-$name" nat="nat-$side" lan_link="lan-$name"
    ip netns add "$node"
    ip link add name "$lan_link" netns "$nat" type veth peer name private netns "$node"
    in_ns "$nat" ip link set "$lan_link" master lan
    in_ns "$nat" ip link set "$lan_link" up
    in_ns "$node" ip addr add "$lan_address/24" dev private
    in_ns "$node" ip link set private up
    in_ns "$node" ip link set lo up
    in_ns "$node" ip route add default via "${lan_address%.*}.1"
}

attach_router() {
    local side=$1 lan=$2 transit=$3 external_port=$4 peer_transit=$5
    local nat="nat-$side" uplink="uplink-$side"
    ip netns add "$nat"
    ip link add name "$uplink" type veth peer name public netns "$nat"
    ip addr add "$transit.1/24" dev "$uplink"
    ip link set "$uplink" up
    in_ns "$nat" ip addr add "$transit.2/24" dev public
    in_ns "$nat" ip link add name lan type bridge
    in_ns "$nat" ip addr add "$lan.1/24" dev lan
    in_ns "$nat" ip link set public up
    in_ns "$nat" ip link set lan up
    in_ns "$nat" ip link set lo up
    in_ns "$nat" ip route add default via "$transit.1"
    [[ $(in_ns "$nat" cat /proc/sys/net/ipv4/ip_forward) == 1 ]] || in_ns "$nat" sysctl -w net.ipv4.ip_forward=1
    attach_node "$side" "$side" "$lan.2"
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
        in_ns "$nat" iptables -t nat -A POSTROUTING -o public -p udp -s "$lan.2" -d "$peer_transit.2" \
            -j SNAT --to-source "$transit.2:$((external_port + 1))"
    fi
    in_ns "$nat" iptables -t nat -A POSTROUTING -o public -p udp -s "$lan.2" \
        -j SNAT --to-source "$transit.2:$external_port"
    in_ns "$nat" iptables -t nat -A POSTROUTING -o public -p udp -j MASQUERADE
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

nodes=(a b)
if [[ -n $wss_launcher ]]; then
    for index in {3..5}; do
        attach_node "a$index" a "$lan_a.$index"
        attach_node "b$index" b "$lan_b.$index"
        nodes+=("a$index" "b$index")
    done
fi

punch_block_seconds=${CONTROLLER_NAT_PUNCH_BLOCK_SECONDS:-0}
[[ $punch_block_seconds =~ ^(0|[1-9][0-9]*)$ ]]
filter_punch() {
    iptables "$1" FORWARD -i uplink-a -o uplink-b -p udp --dport "$udp_b" -j DROP
    iptables "$1" FORWARD -i uplink-b -o uplink-a -p udp --dport "$udp_a" -j DROP
}
if (( punch_block_seconds > 0 )); then filter_punch -A; fi

relay="$transit_a.1:$http_port"
stun="$transit_a.1:$stun_port"
account=$(cat /proc/sys/kernel/random/uuid)
for side in "${nodes[@]}"; do
    mkdir -p "$side"
    tr -d '-' </proc/sys/kernel/random/uuid >"$side/machine-id"
    listen="0.0.0.0:$http_port"
    if [[ -n $wss_launcher ]]; then listen=; fi
    jq -n --arg listen "$listen" --arg stun "$stun" --arg account "$account" \
        --argjson keepalive "$keepalive" \
        '{role:"node",$stun,$account,$keepalive} + (if $listen=="" then {} else {$listen} end)' >"$side/config.json"
    sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12})$/\1-\2-\3-\4-\5/' "$side/machine-id" >"$side/id"
done
id_a=$(<a/id)
id_b=$(<b/id)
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

case_name=vpn::nat_case::controller_nat
relay_delay=${CONTROLLER_NAT_RELAY_DELAY:-0}
default_probe_seconds=12
if [[ -n $update_binary ]]; then
    # After handover the peers rediscover the successor and its UDP port.
    # The isolated WSS case retains its overall 570-second bound.
    default_probe_seconds=150
fi
probe_seconds=${CONTROLLER_NAT_PROBE_SECONDS:-$default_probe_seconds}
[[ $relay_delay =~ ^(0|[1-9][0-9]*)$ && $probe_seconds =~ ^[1-9][0-9]*$ ]]
start_relay() {
    CONTROLLER_NAT_CONFIG="$evidence/relay.json" "$test_bin" --exact "$case_name" --ignored --nocapture >relay.log 2>&1 &
    relay_pid=$!
}
controller_pids=()
soak_pids=()
cleanup_case() {
    if (( ${#soak_pids[@]} )); then
        touch soak.stop
        for pid in "${soak_pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    fi
    for pid in "${controller_pids[@]}"; do kill -KILL -- "-$pid" 2>/dev/null || true; done
    if [[ -n ${relay_pid:-} ]]; then kill -TERM "$relay_pid" 2>/dev/null || true; fi
    if [[ -n ${stun_pid:-} ]]; then kill -TERM "$stun_pid" 2>/dev/null || true; fi
}
if [[ -n $update_binary ]]; then
    trap cleanup_case EXIT
    trap 'exit 143' TERM
fi
wss_get() {
    curl --noproxy '*' --cacert relay.crt --max-time 2 \
        --resolve "$wss_host:443:${transit_a}.1" \
        -H "Authorization: Bearer $account" "${@:2}" "https://$wss_host$1"
}
relay_requests() {
    awk -v path="$1" -v status="$2" '$1 == path && $2 == status { count++ } END { print count+0 }' nginx/access.log
}
check_registrations() {
    local directory=$1 node key
    wss_get /remote -fsS >"$directory" || return 1
    jq -e --slurpfile expected expected-directory.json 'sort == $expected[0]' "$directory" || return 1
    for node in "${nodes[@]}"; do
        key=$(<"$node/id")
        wss_get "/remote/$key/v1/info" -fsS |
            jq -e --arg id "$key" '.id == $id' >/dev/null || return 1
    done
}
check_delivery() {
    local attempt
    for ((attempt = 0; attempt < 150; attempt++)); do
        if [[ -f b/releases/$candidate_name ]]; then break; fi
        sleep 1
    done
    (( attempt < 150 ))
    # The installed executable can appear before the successor takes over.
    for ((attempt = 0; attempt < 150; attempt++)); do
        if ! kill -0 "$predecessor" 2>/dev/null; then break; fi
        sleep 1
    done
    (( attempt < 150 ))
    printf '%s  %s\n' "$candidate_sha" "b/releases/$candidate_name" | sha256sum -c >b/update-sha.log
}
check_updated_identity() {
    local attempt
    for ((attempt = 0; attempt < 25; attempt++)); do
        if wss_get "$path" -fsS >b/updated.json 2>/dev/null &&
            jq -e --arg id "$id_b" '.id == $id' b/updated.json >/dev/null; then
            break
        fi
        sleep 1
    done
    (( attempt < 25 ))
}
if [[ -n $wss_launcher ]]; then
    unset CONTROLLER_NAT_RELAY
    mkdir -p faults/local faults/remote
    printf '%s %s\n' "${transit_a}.1" "$wss_host" >controller-hosts
    if [[ -n $update_binary ]]; then
        update_source="$script_dir/../src/update/consts.rs"
        export CONTROLLER_NAT_UPDATE_HOST
        CONTROLLER_NAT_UPDATE_HOST=$(sed -nE 's/.*const HOST: &str = "([^"]+)".*/\1/p' "$update_source")
        [[ $CONTROLLER_NAT_UPDATE_HOST =~ ^[A-Za-z0-9.-]+$ ]]
        printf '%s %s\n' "${transit_a}.1" "$CONTROLLER_NAT_UPDATE_HOST" >>controller-hosts
        mkdir -p downloads slow/downloads b/controller-logs b/releases
        printf '[]\n' >downloads/manifest.json
        candidate_sha=$(sha256sum "$update_binary" | cut -d ' ' -f1)
        cp "${predecessor_binary:-$update_binary}" b/wasm-direct-controller
        if [[ -z $predecessor_binary ]]; then
            # Change the predecessor hash without changing its Linux code.
            printf '\000' >>b/wasm-direct-controller
        fi
        predecessor_sha=$(sha256sum b/wasm-direct-controller | cut -d ' ' -f1)
        [[ $predecessor_sha != "$candidate_sha" ]]
        printf '%s\n' "$predecessor_sha" >b/predecessor.sha256
        candidate_name="wasm-direct-controller-$candidate_sha"
        cp "$update_binary" "downloads/$candidate_name"
        mtu=$(sed -nE 's/.*const MTU: u32 = ([0-9_]+);.*/\1/p' "$script_dir/../src/vpn/consts.rs" | tr -d _)
        settings() {
            jq -n --arg key "$account" --arg stun "$stun" --argjson mtu "$mtu" \
                '{account:{issuer:"",sub:($key+"-console"),key:$key},vpn:{keepalive:0,$mtu,$stun}}' >"$1/settings.json"
        }
        settings b
        if (( soak_seconds > 0 )); then settings a; fi
    fi
    for side in b a4 b4 a5 b5; do touch "faults/local/$(<"$side/id")"; done
    "$wss_launcher" "$evidence" "${transit_a}.1" "$wss_host" "$http_port" >relay.log 2>&1 &
    relay_pid=$!
    jq -n --arg listen "$stun" '{role:"stun",$listen}' >stun.json
    CONTROLLER_NAT_CONFIG="$evidence/stun.json" "$test_bin" --exact "$case_name" --ignored --nocapture >stun.log 2>&1 &
    stun_pid=$!
    for attempt in {1..40}; do
        if [[ -s relay.crt ]] && wss_get /remote -fsS >relay-ready.json 2>/dev/null; then break; fi
        sleep 1
    done
    jq -e '. == []' relay-ready.json
    http_port=$(sed -nE 's/.*Ipv4Addr::LOCALHOST, ([0-9_]+).*/\1/p' "$script_dir/../src/http/consts.rs" | tr -d _)
    [[ $http_port =~ ^[0-9]+$ ]]
else
    export CONTROLLER_NAT_RELAY="$relay"
    if (( relay_delay == 0 )); then start_relay; fi
fi
for side in "${nodes[@]}"; do
    (
        cd "$side"
        export CONTROLLER_NAT_CONFIG="$PWD/config.json"
        if [[ $side == b && -n $update_binary ]]; then
            set -- "$PWD/wasm-direct-controller" --update --update-period 15 \
                --update-directory "$PWD/releases" --relay --http --vpn \
                --settings "$PWD/settings.json" --logs "$PWD/controller-logs"
        elif [[ $side == a ]] && (( soak_seconds > 0 )); then
            mkdir -p controller-logs
            set -- "$update_binary" --relay --http --vpn \
                --settings "$PWD/settings.json" --logs "$PWD/controller-logs"
        else
            set -- "$test_bin" --exact "$case_name" --ignored --nocapture
        fi
        namespace="/run/netns/node-$side"
        runner=(nsenter --net="$namespace")
        if [[ -n $update_binary ]]; then runner=(setsid "${runner[@]}"); fi
        exec "${runner[@]}" unshare --mount bash -ec '
            mount --bind "$PWD/machine-id" /etc/machine-id
            if [[ -s ../controller-hosts ]]; then
                mount --bind "$PWD/../controller-hosts" /etc/hosts
                mount --bind "$PWD/../relay.crt" "$(realpath /etc/ssl/certs/ca-certificates.crt)"
            fi
            if [[ $1 == "$PWD/wasm-direct-controller" ]]; then
                printf "%s\n" "$BASHPID" >predecessor.pid
            fi
            exec "$@"
        ' bash "$@"
    ) >"$side/controller.log" 2>&1 &
    controller_pids+=("$!")
done

state() { in_ns "node-$1" curl --noproxy '*' -fsS -H 'Connection: close' --max-time 1 "http://127.0.0.1:$http_port/v1/vpn/state"; }
for attempt in {1..15}; do
    if state a >a/before.json 2>/dev/null && state b >b/before.json 2>/dev/null; then break; fi
    sleep 1
done
a=$(jq -er .address a/before.json)
b=$(jq -er .address b/before.json)
[[ $a != "$b" ]]
direct() {
    jq -e --arg address "$2" --arg endpoint "$3" \
        'any(.peers[]; .address==$address and .connected and .path=="vpn_direct" and .endpoint==$endpoint and .via==null)' "$1"
}
if [[ -n $wss_launcher ]]; then
    for attempt in {1..40}; do
        if wss_get /remote -fsS >directory-before.json &&
            jq -e 'length == 3' directory-before.json >/dev/null &&
            (( $(relay_requests "/local/$id_b" 404) > 0 )); then
            break
        fi
        sleep 1
    done
    jq -e --arg id "$id_b" 'length == 3 and index($id) == null' directory-before.json
    for side in b a4 b4 a5 b5; do
        (( $(relay_requests "/local/$(<"$side/id")" 404) > 0 ))
        status=$(wss_get "/remote/$(<"$side/id")/v1/info" -sS -o /dev/null -w '%{http_code}')
        [[ $status == 404 ]]
    done
    # Observe the registered source through the same relay endpoint as vpn-auto.
    source_state="/remote/$id_a/v1/vpn/state"
    wss_get "$source_state" -fsS >a/peer-missing.json
    : >a/blocked-peers.tsv
    for side in b a4 b4 a5 b5; do
        key=$(<"$side/id")
        missing_peer=$(state "$side" | jq -er '.address | strings | select(length > 0)')
        status=$(wss_get "/remote/$key/v1/vpn/state" -sS -o /dev/null -w '%{http_code}')
        [[ $status == 404 ]]
        observation=$(jq -er --arg peer "$missing_peer" '
            select(.peers | type == "array") |
            (first(.peers[] | select(.address == $peer)) // null) |
            if . == null then "relay:peer_missing"
            elif .connected != true then "relay:connected=false"
            elif (.path | IN("l3_direct", "vpn_direct", "via")) then "relay:path"
            elif .path != null then "relay:unsupported_path"
            elif .via != null then "relay:connected=true;via"
            elif (has("path") or has("transport") or has("via") | not) then
                "relay:connected=true;path_fields_missing"
            elif (.endpoint | type == "string" and length > 0) then
                "relay:connected=true;direct_kind_unavailable"
            else "relay:connected=true;endpoint_unavailable" end' a/peer-missing.json)
        # The release executable can initiate rendezvous before it registers.
        if [[ $side != b || -z $update_binary ]]; then
            [[ $observation == relay:peer_missing ]]
        fi
        printf '%s\t%s\t%s\n' "$side" "$status" "$observation" >>a/blocked-peers.tsv
    done
    cat "${nodes[@]/%//id}" | jq -Rs 'split("\n") | map(select(length > 0)) | sort' >expected-directory.json
    path="/remote/$id_b/v1/info"
    if [[ -n $update_binary ]]; then
        predecessor=$(<b/predecessor.pid)
        (( $(relay_requests /downloads/manifest.json 200) > 0 ))
        [[ ! -e b/releases/$candidate_name ]]
        kill -0 "$predecessor"
        if [[ $update_first == 0 ]]; then touch "slow/downloads/$candidate_name"; fi
        arch=$(uname -m)
        platform=$(uname -s | tr '[:upper:]' '[:lower:]')
        jq -n --arg arch "$arch" --arg platform "$platform" --arg sha "$candidate_sha" \
            --arg url "https://$CONTROLLER_NAT_UPDATE_HOST/downloads/$candidate_name" \
            '[{kind:"wasm-direct-controller",$arch,$platform,sha256:$sha,$url}]' >downloads/manifest.next
        mv downloads/manifest.next downloads/manifest.json
        if [[ $update_first == 1 ]]; then
            check_delivery
            # A new rejection after the predecessor exits belongs to the
            # successor. Keep the route blocked until it actually tries WSS.
            rejected=$(relay_requests "/local/$id_b" 404)
            for attempt in {1..30}; do
                if (( $(relay_requests "/local/$id_b" 404) > rejected )); then break; fi
                sleep 1
            done
            (( attempt < 30 ))
            wss_get /remote -fsS >b/directory-during-update.json
            jq -e --arg id "$id_b" 'length == 3 and index($id) == null' b/directory-during-update.json
            [[ $(wss_get "$path" -sS -o /dev/null -w '%{http_code}') == 404 ]]
        fi
    fi
    rm faults/local/*
    for ((attempt = 0; attempt < 70; attempt++)); do
        if check_registrations directory-after.json >registration-after.log 2>&1; then
            break
        fi
        sleep 1
    done
    (( attempt < 70 ))
    if [[ $update_first == 1 ]]; then check_updated_identity; fi
    mkdir -p "faults${path%/*}"
    touch "faults$path"
    closed=$(relay_requests "/local/$id_b" 101)
    [[ $(wss_get "$path" -sS -o /dev/null -w '%{http_code}') == 404 ]]
    wss_get /remote -fsS | jq -e --arg id "$id_b" 'index($id) != null'
    # Nginx writes the 101 access entry when a WebSocket closes. The key
    # session checks its own route even while auxiliary sessions stay open.
    for attempt in {1..270}; do
        if (( $(relay_requests "/local/$id_b" 101) > closed )); then break; fi
        sleep 1
    done
    (( attempt < 270 ))
    rm "faults$path"
    for attempt in {1..25}; do
        if wss_get "$path" -fsS >b/renewed.json 2>/dev/null &&
            jq -e --arg id "$id_b" '.id == $id' b/renewed.json >/dev/null; then
            break
        fi
        sleep 1
    done
    (( attempt < 25 ))
    if [[ -n $update_binary && $update_first == 0 ]]; then
        # The route renewal runs during the stalled download. The installed
        # executable and its WSS identity must survive the download timeout.
        grep -hF 'failed to take the release that follows the controller: timed out' \
            b/controller-logs/*.log >b/update-timeout.log
        [[ ! -e b/releases/$candidate_name ]]
        kill -0 "$predecessor"
        rm "slow/downloads/$candidate_name"
        check_delivery
        check_updated_identity
    fi
fi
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
    # Emulate PCP MAP (RFC 6887 §11) for the live socket. A successor can
    # take the spare port while the predecessor still owns the first one.
    state b >b/mapping.json
    port_b=$(jq -er '.port | select(type == "number" and . > 0 and . <= 65535)' b/mapping.json)
    in_ns nat-b iptables -t nat -A PREROUTING -i public -p udp -d "$transit_b.2" --dport "$udp_b" \
        -j DNAT --to-destination "$lan_b.2:$port_b"
    in_ns nat-b iptables -A FORWARD -i public -o lan -p udp -d "$lan_b.2" --dport "$port_b" \
        -m conntrack --ctstate NEW -j ACCEPT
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
    if [[ $side == a ]]; then
        key=$id_a peer=$b endpoint=$endpoint_b
    else
        key=$id_b peer=$a endpoint=$endpoint_a
    fi
    path="/remote/$key/v1/vpn/echo"
    if [[ -n $wss_launcher ]]; then
        wss_get "/remote/$key/v1/vpn/state" -fsS >"$side/relay-direct.json"
        direct "$side/relay-direct.json" "$peer" "$endpoint"
        wss_get "$path" -fsS --max-time 8 -H 'Content-Type: application/json' \
            --data-binary "\"$peer\"" >"$side/echo.json"
    else
        curl --noproxy '*' -fsS --max-time 8 -H 'Content-Type: application/json' \
            --data-binary "\"$peer\"" "http://$relay$path" >"$side/echo.json"
    fi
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
if (( soak_seconds > 0 )); then
    source "$script_dir/vpn-nat-soak.sh"
    controller_soak
fi
if [[ -n $wss_launcher ]]; then
    check_registrations directory-final.json
    kill -TERM "$relay_pid" "$stun_pid"
    wait "$relay_pid" 2>/dev/null || [[ $? == 143 ]]
    if wss_get /remote -fsS >/dev/null 2>&1; then exit 1; fi
else
    kill -KILL "$relay_pid"
    wait "$relay_pid" 2>/dev/null || [[ $? == 137 ]]
fi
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
