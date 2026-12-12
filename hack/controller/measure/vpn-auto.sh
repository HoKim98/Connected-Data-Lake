#!/bin/sh
# Periodic read-only VPN probes. Run --once before starting --loop with setsid/nohup.
set -eu
export PATH=/usr/local/bin:/usr/bin:/bin
export TZ=Asia/Seoul
umask 077

mode=${1:---once}
case "$mode" in --once|--loop|--measure) ;; *) exit 2 ;; esac
# The MEMORY origin, the relay origin and the VM folders come from site.sh.
. "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/site.sh"
memory=$CDL_MEMORY_ORIGIN
live=memory/live/conductor
matrix=files/20261207-conductor-vpn-paths/account-vpn-matrix-auto.tsv
svg=$live/visuals/vpn-pairs.svg
via_svg=$live/visuals/vpn-via-pairs.svg
visuals=$live/visuals.tsv
diary_log=$live/log.md
log=$live/vpn-auto.log
relay=${VPN_RELAY_ORIGIN:-${CDL_RELAY_ORIGIN:?}}/remote
master=2026-12-07T12:21:12Z
lane=vpn-auto
# No device, host or transport is written here (master 2026-12-11T06:49:50Z): discover reads both lists
# from MEMORY each cycle, one entry a line; VPN_EXCLUDE, VPN_PROBE_TRANSPORTS and VPN_VM_HOST override them.
exclude_list=$live/vpn-exclude.txt
transport_list=$live/vpn-transports.txt
vm_host_list=$live/vpn-vm-host.txt
vm_host=
work=$(mktemp -d /dev/shm/conductor-vpn-auto.XXXXXX)
trap 'rm -rf -- "$work"; cdl_site_close' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Hold the tmpfs lock for the process lifetime.
if [ "$mode" != --measure ]; then
    exec 9>/dev/shm/conductor-vpn-auto.lock
    flock -n 9
fi

now() { date '+%F %R KST'; }
get() { curl -fsS --max-time 20 -H 'X-Player: conductor' "$memory/$1" -o "$2"; }
put() {
    curl -fsS --max-time 20 -H 'X-Player: conductor' -H 'Content-Type: text/plain' \
        -T "$2" "$memory/api/v2/$1" >/dev/null
}
publish() {
    put "$1" "$2" && get "$3" "$work/readback" && cmp -s "$2" "$work/readback"
}
guest() {
    case "$1" in
        vm:*)
            [ -n "$vm_host" ] || return 1
            timeout 23 ssh -nT -o BatchMode=yes -o ConnectTimeout=6 -- "$vm_host" \
                "CDL_VM_ROOT='$CDL_BUILD_ROOT/controller-vm' CDL_VM_USER='$(cdl_fleet user "${1#vm:}")' sh '$CDL_BUILD_WORKTREE/hack/controller/measure/vm.sh' '$(cdl_fleet identity "${1#vm:}")' '$2'"
            ;;
        ssh:*)
            timeout 23 ssh -nT -o BatchMode=yes -o ConnectTimeout=6 -- "${1#ssh:}" "$2"
            ;;
    esac
}

read_state() {
    while IFS="$tab" read -r id name platform membership last_seen stopped; do
        (
            transport=$(awk -F '\t' -v id="$id" '$1==id {print $2; exit}' "$work/sources")
            status=$(curl -sS --max-time 12 -H @"$work/auth" -w '%{http_code}' \
                "$relay/$id/v1/vpn/state" -o "$work/state-$id" 2>"$work/state-error-$id") || :
            printf '%s\n' "${status:-000}" >"$work/state-status-$id"
            if [ "$status" = 200 ] &&
                jq -e 'type=="object" and (.peers | type=="array")' "$work/state-$id" >/dev/null 2>&1; then
                printf 'relay\n' >"$work/state-source-$id"
            elif [ -n "$transport" ] &&
                guest "$transport" 'curl -fsS --max-time 5 http://127.0.0.1:17832/v1/vpn/state' >"$work/local-state-$id" 2>/dev/null &&
                jq -e 'type=="object" and (.peers | type=="array")' "$work/local-state-$id" >/dev/null; then
                mv "$work/local-state-$id" "$work/state-$id"
                printf 'local\n' >"$work/state-source-$id"
            else
                printf '{}\n' >"$work/state-$id"
                printf 'unavailable\n' >"$work/state-source-$id"
                printf 'VPN state unavailable\t%s\n' "$id" >"$work/warn-state-$1-$id"
            fi
        ) &
    done <"$work/devices"
    wait
}

discover() {
    if [ -n "${VPN_EXCLUDE+set}" ]; then
        EXCLUDE=$VPN_EXCLUDE
    else
        get "api/v2/$exclude_list" "$work/exclude" || return 1
        EXCLUDE=$(tr -s '\r\n\t' '   ' <"$work/exclude")
    fi
    if [ -n "${VPN_PROBE_TRANSPORTS:-}" ]; then
        transports=$VPN_PROBE_TRANSPORTS
    else
        get "api/v2/$transport_list" "$work/transports" || return 1
        transports=$(tr -s '\r\n\t' '   ' <"$work/transports")
    fi
    [ -n "$transports" ] || return 1
    if [ -n "${VPN_VM_HOST:-}" ]; then
        vm_host=$VPN_VM_HOST
    else
        get "api/v2/$vm_host_list" "$work/vm-host" || return 1
        vm_host=$(tr -d ' \r\n\t' <"$work/vm-host")
    fi
    # Probe /v1/info on each transport before trusting it as a measurement source.
    for transport in $transports; do
        case "$transport" in *[!a-zA-Z0-9:._-]*) continue ;; esac
        (
            if guest "$transport" 'curl -fsS --max-time 5 http://127.0.0.1:17832/v1/info' >"$work/info-$transport" 2>"$work/source-error-$transport"; then
                jq -er --arg transport "$transport" '[.controllerId,$transport] | @tsv' \
                    "$work/info-$transport" >"$work/source-$transport"
            fi
        ) &
    done
    wait
    : >"$work/sources"
    for source in "$work"/source-*; do
        if [ -s "$source" ]; then cat "$source" >>"$work/sources"; fi
    done

    # The account's existing controller supplies the relay authorization in memory.
    authorized=0
    for transport in $transports; do
        if [ -s "$work/source-$transport" ] &&
            guest "$transport" 'curl -fsS --max-time 5 http://127.0.0.1:17832/v1/account' >"$work/account" 2>/dev/null &&
            jq -er '"Authorization: Bearer " + (.key | select(test("^[^[:space:][:cntrl:]]+$")))' \
                "$work/account" >"$work/auth"; then
            authorized=1
            break
        fi
    done
    rm -f "$work/account"
    [ "$authorized" = 1 ] || return 1
    curl -fsS --max-time 18 -H @"$work/auth" "$relay" -o "$work/remote" || return 1
    jq -er '.[] | select(type=="string" and test("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"))' \
        "$work/remote" >"$work/seeds" || return 1
    while read -r seed; do
        curl -fsS --max-time 12 -H @"$work/auth" "$relay/$seed/v1/workspace" -o "$work/workspace-$seed" 2>/dev/null &
    done <"$work/seeds"
    while IFS="$tab" read -r id transport; do
        if grep -Fxq "$id" "$work/seeds"; then
            guest "$transport" 'curl -fsS --max-time 8 http://127.0.0.1:17832/v1/workspace' \
                >"$work/workspace-local-$transport" 2>/dev/null &
        fi
    done <"$work/sources"
    wait
    jq -es '
        [.[].controllers // {} | to_entries[]] | group_by(.key) |
        map(max_by(.value.lastSeen // .value.last_seen // 0)) | from_entries |
        select(length > 0)
    ' "$work"/workspace-* >"$work/current" || return 1

    # Preserve previously observed account members across relay disconnects.
    printf '{}\n' >"$work/cached"
    if get "$matrix" "$work/previous" ||
        { [ -n "${VPN_ROSTER_CACHE:-}" ] && cp "$VPN_ROSTER_CACHE" "$work/previous"; }; then
        jq -Rn '
          [inputs | split("\t") |
           select(.[0] != "time_kst") |
           if length==18 then
               ({key:.[12],value:{info:{name:.[3],platform:.[14]}}},
                {key:.[13],value:{info:{name:.[4],platform:.[15]}}})
           elif length>=22 then
               {key:.[3],value:{info:{name:.[1],platform:.[14]},lastSeen:(try (.[17]|tonumber) catch null),
                   stopped:(if .[18]=="NA" then null else .[18]=="true" end)}}
           else empty end] | from_entries
        ' <"$work/previous" >"$work/cached" || return 1
    elif [ -n "${VPN_BOOTSTRAP_WORKSPACE:-}" ]; then
        jq -e '.controllers | select(type=="object")' "$VPN_BOOTSTRAP_WORKSPACE" >"$work/cached" || return 1
    fi
    jq -er --slurpfile cached "$work/cached" --slurpfile seeds "$work/remote" '
      . as $current | $seeds[0] as $active |
      # Every account device seen now or before (offline included), no fixed count.
      ($cached[0] + $current) | select(($active - keys | length)==0) | to_entries[] |
      select(.key | test("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")) |
      [.key, ((.value.info.name // .key) | gsub("[[:cntrl:]]"; " ")), .value.info.platform,
       (if .key as $id | $active | index($id) then "registered" else "offline_roster" end),
       (.value.lastSeen // .value.last_seen // "NA"),
       (if .value.stopped==null then "NA" else .value.stopped end)] | @tsv
    ' "$work/current" >"$work/devices" || return 1
    count=$(wc -l <"$work/devices")
    [ "$count" -ge 2 ] || return 1
    awk -F "$tab" -v ex="$EXCLUDE" 'BEGIN {n = split(ex, e, " "); for (i = 1; i <= n; i++) skip[e[i]] = 1} !($1 in skip) && !($2 in skip)' "$work/devices" >"$work/devices-kept" && mv "$work/devices-kept" "$work/devices" || return 1
    count=$(wc -l <"$work/devices")
    read_state before

    : >"$work/inventory"
    while IFS="$tab" read -r id name platform membership last_seen stopped; do
        ip=$(jq -r '.address // empty | select(type=="string" and test("^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.[0-9]{1,3}\\.[0-9]{1,3}$"))' "$work/state-$id") || return 1
        if [ -z "$ip" ]; then
            suffix=${id##*-}
            host=$(( (0x${suffix#????} % 4194302) + 1 ))
            ip=100.$((64 + (host >> 16))).$(((host >> 8) & 255)).$((host & 255))
        fi
        transport=$(awk -F '\t' -v id="$id" '$1==id {print $2; exit}' "$work/sources")
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "${name:-$id}" "$platform" "$ip" "${transport:--}" "$membership" "$last_seen" "$stopped" >>"$work/inventory"
    done <"$work/devices"
    awk -F '\t' 'seen[$4]++ {exit 1}' "$work/inventory"
}

path_observation() {
    state_source=$(cat "$work/state-source-$1")
    jq -r --arg ip "$2" --arg source "$state_source" '
        (first(.peers[]? | select(.address==$ip)) // null) as $peer |
        (if $source=="unavailable" then ["NA", "state_unavailable"]
         elif $peer==null then ["NA", "peer_missing"]
         elif $peer.connected!=true then ["NA", "connected=false"]
         elif ($peer.path | IN("l3_direct", "vpn_direct", "via")) then [$peer.path, "path"]
         elif $peer.path!=null then ["NA", "unsupported_path"]
         elif $peer.via!=null then ["via", "connected=true;via"]
         elif ($peer | has("path") or has("transport") or has("via") | not) then
             ["NA", "connected=true;path_fields_missing"]
         elif ($peer.endpoint | type=="string" and length>0) then
             ["NA", "connected=true;direct_kind_unavailable"]
         else ["NA", "connected=true;endpoint_unavailable"]
         end) | .[1] = ($source + ":" + .[1]) | @tsv
    ' "$work/state-$1"
}

stable_direct() {
    jq -es --arg ip "$2" '
        map([.peers[]? | select(.address==$ip and .connected==true and
            .path=="vpn_direct" and .via==null) | .endpoint |
            select(type=="string" and length>0)][0]) |
        length==2 and .[0]!=null and .[0]==.[1]
    ' "$work/before-state-$1" "$work/state-$1" >/dev/null
}

measure_source() {
    a=$1
    IFS="$tab" read -r id_a name_a os_a ip_a transport membership last_seen stopped <<DATA
$(sed -n "${a}p" "$work/inventory")
DATA
    b=0
    while IFS="$tab" read -r id_b name_b os_b ip_b rest; do
        b=$((b + 1))
        [ "$a" -ne "$b" ] || continue
        result=$work/probe-$a-$b
        sent=NA
        replies=NA
        error=-
        if [ "$(path_observation "$id_a" "$ip_b" | cut -f1)" = vpn_direct ] &&
            [ "$(path_observation "$id_b" "$ip_a" | cut -f1)" = vpn_direct ]; then
            status=$(curl -sS --max-time 12 -H @"$work/auth" -H 'Content-Type: application/json' \
                --data-binary "\"$ip_b\"" -w '%{http_code}' -o "$result" \
                "$relay/$id_a/v1/vpn/echo" 2>/dev/null) || status=000
            if [ "$status" = 200 ]; then
                if counts=$(jq -er '[.sent, .replies] | select(all(.[]; type=="number" and .>=0 and floor==.) and .[0]<=3 and .[1]<=.[0]) | @tsv' "$result"); then
                    IFS="$tab" read -r sent replies <<DATA
$counts
DATA
                else
                    error="Invalid relay ICMP counts"
                fi
            else
                error="Relay ICMP HTTP $status"
            fi
        else
            error="Bidirectional VPN direct path unavailable before probe"
        fi
        printf '%s\t%s\t%s\n' "$sent" "$replies" "$error" >"$work/ping-$a-$b"
    done <"$work/inventory"
}

render() {
    awk -F '\t' -v view="$1" '
    function xml(s) {
        gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s)
        return s
    }
    FNR==NR {name[++n]=$2; id[n]=$1; duplicate[$2]++; next}
    FNR>1 {
        a=$11; b=$12
        via=($10=="via")
        color[a,b]=(view=="via" ? (via ? "#1967d2" : "#9aa0a6") :
            ($26!="yes" || $9=="NA" ? "#9aa0a6" : $9+0 ? "#1e8e3e" : "#d93025"))
        if (via) via_pairs[(a<b ? a SUBSEP b : b SUBSEP a)]=1
        measured+=($26=="yes" && $8==3)
        if ($26=="yes" && $8==3 && $9+0>0) replies[(a<b ? a SUBSEP b : b SUBSEP a)]=1
    }
    END {
        print "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"760\" height=\"575\" viewBox=\"0 0 760 575\" font-family=\"sans-serif\" font-size=\"11\">"
        if (view=="via")
            title=sprintf("VPN 경유 경로 (%d/%d쌍 관측)", length(via_pairs), n*(n-1)/2)
        else
            title=sprintf("VPN 홀펀칭 방향 표 (%d/%d 측정, 응답 %d쌍)", measured, n*(n-1), length(replies))
        printf "<text x=\"10\" y=\"18\" font-size=\"14\" font-weight=\"bold\">%s</text>\n", title
        print "<text x=\"10\" y=\"38\">행은 출발지, 열은 목적지</text>"
        for (i=1;i<=n;i++) {
            label=xml(name[i] (duplicate[name[i]]>1 ? " (" substr(id[i],1,8) ")" : ""))
            printf "<text x=\"268\" y=\"%d\" text-anchor=\"end\">%s</text>\n", 234+(i-1)*40,label
            printf "<text transform=\"translate(%d,205) rotate(-45)\">%s</text>\n", 290+(i-1)*40,label
            for (j=1;j<=n;j++)
                printf "<rect x=\"%d\" y=\"%d\" width=\"40\" height=\"40\" fill=\"%s\" stroke=\"#555\"/>\n", 274+(j-1)*40,210+(i-1)*40,(i==j ? "#ffffff" : color[i,j])
        }
        if (view=="via") {
            print "<rect x=\"274\" y=\"545\" width=\"12\" height=\"12\" fill=\"#1967d2\"/><text x=\"290\" y=\"555\">경유 관측</text>"
        } else {
            print "<rect x=\"274\" y=\"545\" width=\"12\" height=\"12\" fill=\"#1e8e3e\"/><text x=\"290\" y=\"555\">응답</text>"
            print "<rect x=\"334\" y=\"545\" width=\"12\" height=\"12\" fill=\"#d93025\"/><text x=\"350\" y=\"555\">무응답</text>"
        }
        print "<rect x=\"394\" y=\"545\" width=\"12\" height=\"12\" fill=\"#9aa0a6\"/><text x=\"410\" y=\"555\">미확인</text></svg>"
    }' "$work/inventory" "$work/matrix"
}

update_graph() {
    path=$live/graphs.tsv
    for attempt in 1 2 3 4 5; do
        get "api/v2/$path" "$work/old" || return 1
        awk -F '\t' -v response="$1" -v route="$2" -v pairs="$3" '
          BEGIN {OFS=FS}
          $1=="최적화" && $2=="VPN 응답 쌍" {a++; $4=response; $5=pairs}
          $1=="최적화" && $2=="VPN 경로 종류 확인 쌍" {b++; $4=route; $5=pairs}
          {print}
          END {if (a!=1 || b!=1) exit 1}
        ' "$work/old" >"$work/new" || return 1
        get "api/v2/$path" "$work/latest" || return 1
        cmp -s "$work/old" "$work/latest" || continue
        put "$path" "$work/new" || return 1
        get "api/v2/$path" "$work/readback" || return 1
        cmp -s "$work/new" "$work/readback" && return 0
    done
    return 1
}

update_visuals() {
    # Keep one immutable history row for every successful measurement cycle.
    stamp=$1
    response=$2
    get "api/v2/$visuals" "$work/visuals-old" || return 1
    awk -F '\t' -v OFS='\t' -v stamp="$stamp" -v response="$response" -v pairs="$pairs" -v svg="$svg" -v via_svg="$via_svg" \
        '$4!=via_svg {print} END {
            print "VPN 쌍 표", stamp, "lane-vpn-auto", svg, "VPN 응답 쌍 " response "/" pairs
            print "VPN 경유 쌍 표", stamp, "lane-vpn-auto", via_svg, "VPN 경유 경로 관측"
        }' \
        "$work/visuals-old" >"$work/visuals-new" || return 1
    put "$visuals" "$work/visuals-new" || return 1
    get "api/v2/$visuals" "$work/visuals-readback" || return 1
    cmp -s "$work/visuals-new" "$work/visuals-readback"
}

update_diary_log() {
    stamp=$1
    measured=$2
    response=$3
    route=$4
    get "api/v2/$diary_log" "$work/diary-old" || return 1
    line="- $stamp vpn-auto: 잰 방향 $measured/$directions, 응답 $response/$pairs, 경로 확인 $route"
    {
        printf '%s\n' "$line"
        cat "$work/diary-old"
    } >"$work/diary-new" || return 1
    awk -v day="${stamp% *}" '
        $0 ~ "^- " day " .*vpn-auto:" {n++}
        {line[NR]=$0}
        END {
            drop=n>20 ? n-20 : 0
            seen=0
            for (i=1;i<=NR;i++) {
                if (line[i] ~ "^- " day " .*vpn-auto:") {
                    seen++
                    if (seen<=drop) continue
                }
                print line[i]
            }
        }
    ' "$work/diary-new" >"$work/diary-capped" || return 1
    put "$diary_log" "$work/diary-capped" || return 1
    get "api/v2/$diary_log" "$work/diary-readback" || return 1
    cmp -s "$work/diary-capped" "$work/diary-readback"
}

cycle() {
    stage=inventory
    discover || return 1
    for state in "$work"/state-*; do
        cp "$state" "$work/before-${state##*/}" || return 1
    done
    stage=icmp
    for a in $(seq "$count"); do
        measure_source "$a" &
    done
    wait
    stage=peer-state
    read_state after
    rm -f "$work/auth"
    stamp=$(now)
    printf 'time_kst\tsource\ttarget\tsource_id\ttarget_id\tsource_vpn_ip\ttarget_vpn_ip\ticmp_sent\ticmp_replies\tpeer_path\tsource_index\ttarget_index\tcommand\tmeasurement_error\tsource_platform\tsource_transport\tsource_inventory\tsource_last_seen_ms\tsource_stopped\tsource_relay_vpn_state_http\tsource_last_seen_kst\tsource_relay_error\ttarget_peer_path\tsource_path_evidence\ttarget_path_evidence\tstable_vpn_direct\n' >"$work/matrix"
    for ping in "$work"/ping-*; do
        suffix=${ping##*/ping-}
        a=${suffix%-*}
        b=${suffix#*-}
        IFS="$tab" read -r sent replies error <"$ping" || return 1
        IFS="$tab" read -r id_a name_a os_a ip_a transport roster_a last_seen stopped <<DATA
$(sed -n "${a}p" "$work/inventory")
DATA
        IFS="$tab" read -r id_b name_b os_b ip_b rest <<DATA
$(sed -n "${b}p" "$work/inventory")
DATA
        observation_a=$(path_observation "$id_a" "$ip_b") || return 1
        observation_b=$(path_observation "$id_b" "$ip_a") || return 1
        IFS="$tab" read -r path_a evidence_a <<DATA
$observation_a
DATA
        IFS="$tab" read -r path_b evidence_b <<DATA
$observation_b
DATA
        seen=NA
        if [ "$last_seen" != NA ]; then
            seen=$(date -d "@$((last_seen / 1000))" '+%F %R KST') || return 1
        fi
        relay_error=$(awk 'NF {gsub(/[[:cntrl:]]/, " "); print substr($0, 1, 250); exit}' "$work/state-error-$id_a")
        status=$(cat "$work/state-status-$id_a")
        stable=no
        if [ "$path_a" = vpn_direct ] && [ "$path_b" = vpn_direct ] &&
            stable_direct "$id_a" "$ip_b" && stable_direct "$id_b" "$ip_a"; then
            stable=yes
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$stamp" "$name_a" "$name_b" "$id_a" "$id_b" "$ip_a" "$ip_b" "$sent" "$replies" "$path_a" "$a" "$b" \
            "relay POST /v1/vpn/echo" "$error" "$os_a" "$transport" "$roster_a" "$last_seen" "$stopped" "$status" "$seen" "${relay_error:--}" \
            "$path_b" "$evidence_a" "$evidence_b" "$stable" >>"$work/matrix"
    done
    directions=$((count * (count - 1)))
    pairs=$((directions / 2))
    counts=$(awk -F '\t' -v directions="$directions" '
        NR>1 {
            n++
            a=$11; b=$12
            key=(a<b ? a SUBSEP b : b SUBSEP a)
            measured+=($8==3)
            if ($26=="yes") {
                direct[key]=1
                if ($8==3 && $9+0>0) reply[key]=1
            }
        }
        END {
            print length(reply),length(direct),measured
        }' "$work/matrix") || return 1
    read -r response route measured <<DATA
$counts
DATA
    if [ "$mode" = --measure ]; then
        cat "$work/matrix"
        return
    fi
    stage=svg-render
    render direct >"$work/svg" && render via >"$work/via-svg" || return 1
    stage=matrix-publish
    publish "$matrix" "$work/matrix" "$matrix" || return 1
    stage=svg-publish
    publish "$svg" "$work/svg" "api/v2/$svg" || return 1
    publish "$via_svg" "$work/via-svg" "api/v2/$via_svg" || return 1
    stage=graph-publish
    update_graph "$response" "$route" "$pairs" || return 1
    stage=visuals-history-publish
    update_visuals "$stamp" "$response" || return 1
    stage=diary-log-publish
    update_diary_log "$stamp" "$measured" "$response" "$route" || return 1
    printf '홀펀칭 응답 %s/%s, 직접 경로 확인 %s/%s, ICMP 측정 %s/%s\n' \
        "$response" "$pairs" "$route" "$pairs" "$measured" "$directions"
}

update_lane() {
    for attempt in 1 2 3 4 5; do
        get "api/v2/$live/lanes.md" "$work/old" || return 1
        awk -F '|' -v pid="$$" -v action="$1" -v master="$master" -v lane="$lane" '
        function trim(s) {sub(/^ +/, "", s); sub(/ +$/, "", s); return s}
        {
            if (trim($2)=="차선" && trim($3)=="엔진" && !separator) {
                table=1
                separate_time=(trim($5)=="master 명령 시각")
            } else if (table && trim($2)=="---" && trim($3)=="---") {
                separator=++lines
                row[lines]=$0
                table=0
                next
            }
            if (trim($2)==lane) {
                if (action=="add") next
                if (trim($(NF-1))==("PID " pid)) next
            }
            row[++lines]=$0
        }
        END {
            if (!separator) exit 1
            for (i=1;i<=lines;i++) {
                print row[i]
                if (i==separator && action=="add") {
                    printf "| %s | 배경 셸 | master %s 56방향 VPN 측정 | ", lane,master
                    if (separate_time) printf "%s | ", master
                    printf "진행 | PID %s |\n", pid
                }
            }
        }' "$work/old" >"$work/new" || return 1
        get "api/v2/$live/lanes.md" "$work/latest" || return 1
        cmp -s "$work/old" "$work/latest" || continue
        put "$live/lanes.md" "$work/new" || return 1
        get "api/v2/$live/lanes.md" "$work/readback" || return 1
        if [ "$1" = add ]; then
            grep -F "| $lane | 배경 셸 |" "$work/readback" | grep -Fq "| PID $$ |" && return 0
        elif ! grep -F "| $lane | 배경 셸 |" "$work/readback" | grep -Fq "| PID $$ |"; then
            return 0
        fi
    done
    return 1
}

record() {
    {
        printf 'last_success=%s failures=%s pid=%s\n' "$last_success" "$failures" "$$"
        cat "$work/events"
    } >"$work/log-next"
    if publish "$log" "$work/log-next" "api/v2/$log"; then return 0; fi
    failures=$((failures + 1))
    printf '%s ERROR MEMORY log publish/readback\n' "$(now)" >>"$work/events"
    printf '%s ERROR MEMORY log publish/readback\n' "$(now)" >&2
    return 1
}

tab=$(printf '\t')
if [ "$mode" = --measure ]; then
    cycle || { printf '%s ERROR %s\n' "$(now)" "$stage" >&2; exit 1; }
    exit 0
fi
last_success=-
failures=0
: >"$work/events"
log_status=$(curl -sS --max-time 20 -H 'X-Player: conductor' -w '%{http_code}' \
    "$memory/api/v2/$log" -o "$work/log-old") || exit 1
case "$log_status" in
    200)
        last_success=$(sed -n '1s/^last_success=\(.*\) failures=.*/\1/p' "$work/log-old")
        failures=$(sed -n '1s/.* failures=\([0-9][0-9]*\) pid=.*/\1/p' "$work/log-old")
        [ -n "$last_success" ] && [ -n "$failures" ] || exit 1
        tail -n +2 "$work/log-old" >"$work/events"
        ;;
    404) ;;
    *) printf '%s ERROR log read: HTTP %s\n' "$(now)" "$log_status" >&2; exit 1 ;;
esac

if [ "$mode" = --loop ]; then
    if ! update_lane add; then
        printf '%s ERROR lanes.md registration\n' "$(now)" >>"$work/events"
        failures=$((failures + 1))
        record || :
        exit 1
    fi
    # Remove the running row on normal termination.
    trap 'update_lane remove || printf "%s ERROR lanes.md cleanup\n" "$(now)" >&2; rm -rf -- "$work"' EXIT
    record || :
fi

while :; do
    start=$(date +%s)
    rm -f "$work"/source-* "$work"/workspace-* "$work"/ping-* "$work"/warn-*
    if cycle >"$work/summary"; then
        success=1
        last_success=$(now)
        printf '%s OK %s\n' "$last_success" "$(cat "$work/summary")" >>"$work/events"
    else
        success=0
        failures=$((failures + 1))
        printf '%s ERROR %s\n' "$(now)" "$stage" >>"$work/events"
    fi
    for warning in "$work"/warn-*; do
        [ -f "$warning" ] || continue
        failures=$((failures + 1))
        printf '%s ERROR %s\n' "$(now)" "$(cat "$warning")" >>"$work/events"
    done
    record || success=0
    if [ "$mode" = --once ]; then
        [ "$success" = 1 ] || exit 1
        cat "$work/summary"
        exit 0
    fi
    for scratch in "$work"/*; do
        [ "$scratch" = "$work/events" ] || rm -f -- "$scratch"
    done
    delay=$((start + 600 - $(date +%s)))
    if [ "$delay" -gt 0 ]; then
        sleep "$delay" 9>&- &
        timer=$!
        trap 'kill "$timer" 2>/dev/null || :; exit 143' TERM
        wait "$timer"
        trap 'exit 143' TERM
    fi
done
