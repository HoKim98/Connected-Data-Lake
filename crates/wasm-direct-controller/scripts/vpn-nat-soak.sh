# Sourced by vpn-nat.sh after both full controllers select direct endpoints.

soak_requests() {
    local side=$1 route=$2 key=$3 i request
    local -a client args=()
    if [[ $route == local ]]; then
        client=(in_ns "node-$side" curl --noproxy '*')
        request="http://$http_loopback:$http_port/v1/info"
    else
        client=(curl --noproxy '*' --cacert relay.crt
            --resolve "$wss_host:443:${transit_a}.1" -H "Authorization: Bearer $account")
        request="https://$wss_host/remote/$key/v1/info"
    fi
    for ((i = 0; i < soak_connections; i++)); do
        args+=(--output /dev/null --url "$request")
    done
    while [[ ! -e soak.stop ]]; do
        "${client[@]}" --silent --show-error --fail --fail-early \
            --header 'Connection: close' --max-time 8 \
            --parallel --parallel-immediate --parallel-max "$soak_connections" \
            --write-out '%{http_code}\n' "${args[@]}" |
            awk -v expected="$soak_connections" -v seconds="$SECONDS" '
                $0 == 200 {ok++}
                END {
                    printf "%d\t%d\t%d\n", seconds, ok, NR
                    exit !(ok == expected && NR == expected)
                }' || return 1
        sleep 1
    done
}

soak_listener() {
    in_ns "node-$1" ss -Hlnpt "src $http_loopback and sport = :$http_port" |
        sed -nE 's/.*pid=([0-9]+),.*/\1/p' | sort -u
}

soak_close_wait() {
    in_ns "node-$1" ss -Hten state close-wait "sport = :$http_port" |
        awk '{
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^sk:/) { print $i; next }
            }
            exit 1
        }' |
        LC_ALL=C sort -u
}

soak_probe() {
    local side=$1 pid=$2 key=$3 peer=$4 endpoint=$5 count retained
    local sockets="$1/soak-close-wait"
    [[ $(soak_listener "$side") == "$pid" ]] || return 1
    soak_close_wait "$side" >"$sockets.next"
    count=$(wc -l <"$sockets.next")
    retained=0
    if [[ -f $sockets ]]; then
        retained=$(LC_ALL=C comm -12 "$sockets" "$sockets.next" | wc -l)
    fi
    mv "$sockets.next" "$sockets"
    printf '%s\t%s\t%s\t%s\n' "$SECONDS" "$pid" "$count" "$retained" >>"$side/soak-sockets.tsv"
    (( retained == 0 )) || return 1
    wss_get "/remote/$key/v1/vpn/state" -fsS >"$side/soak-state.json" &&
        direct "$side/soak-state.json" "$peer" "$endpoint" >/dev/null &&
        in_ns "node-$side" ping -n -c 3 -i 0.2 -w 4 "$peer" >"$side/soak-icmp.log" &&
        grep -Fq '3 packets transmitted, 3 received' "$side/soak-icmp.log"
}

controller_soak() {
    local http_loopback pid_a pid_b started until worker side route count remaining status
    local -a workers=()
    http_loopback=$(ip -j -4 address show dev lo |
        jq -er 'first(.[].addr_info[] | select(.scope == "host") | .local)')
    pid_a=$(soak_listener a)
    pid_b=$(soak_listener b)
    [[ $pid_a =~ ^[0-9]+$ && $pid_b =~ ^[0-9]+$ && $pid_a != "$pid_b" ]]
    [[ /proc/$pid_a/exe -ef $update_binary ]]
    [[ /proc/$pid_b/exe -ef $evidence/b/releases/$candidate_name ]]
    for side in a b; do
        for route in local relay; do
            soak_requests "$side" "$route" "$(<"$side/id")" >"$side/soak-$route.tsv" &
            workers+=("$!")
            soak_pids+=("$!")
        done
    done
    started=$SECONDS
    until=$((started + soak_seconds))
    while :; do
        for worker in "${workers[@]}"; do kill -0 "$worker"; done
        check_registrations soak-directory.json >/dev/null
        soak_probe a "$pid_a" "$id_a" "$b" "$endpoint_b"
        soak_probe b "$pid_b" "$id_b" "$a" "$endpoint_a"
        if (( SECONDS >= until )); then break; fi
        sleep "$((until - SECONDS < 15 ? until - SECONDS : 15))"
    done
    touch soak.stop
    for worker in "${workers[@]}"; do wait "$worker"; done
    soak_pids=()
    for side in a b; do
        # Let the final requests close before testing for retained sockets.
        for ((count = 0; count < 10; count++)); do
            remaining=$(soak_close_wait "$side")
            if [[ -z $remaining ]]; then break; fi
            sleep 1
        done
        (( count < 10 ))
    done
    soak_probe a "$pid_a" "$id_a" "$b" "$endpoint_b"
    soak_probe b "$pid_b" "$id_b" "$a" "$endpoint_a"
    status=0
    grep -Ei 'panicked at|failed to start the watch of the controller:|the controller ends to start again:' \
        {a,b}/controller.log {a,b}/controller-logs/*.log >soak-faults.log || status=$?
    (( status == 1 ))
    printf '%s\t%s\t%s\n' "$((SECONDS - started))" "$pid_a" "$pid_b" >soak-passed.tsv
}
