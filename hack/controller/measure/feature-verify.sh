#!/usr/bin/env bash
# Run from the conductor session. Only explicit, read-only probes run on guests.
set -euo pipefail
export TZ=Asia/Seoul
export LC_ALL=C
umask 077

# The MEMORY origin, the builder, the VMs and the devices left out come from
# MEMORY (site.sh, memory/live/conductor/feature-excluded.txt, one fleet alias
# a line); no device or host is written here (master 2026-12-11T06:49:50Z).
. "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/site.sh"
trap cdl_site_close EXIT
base=$CDL_MEMORY_ORIGIN
files=$base/api/v2/files/20261208-conductor-feature-verify
live=live/conductor
vm_host=${VM_HOST-${CDL_BUILDER:?}}
physical=$(cdl_fleet_where kind physical)
if [[ -z ${FEATURE_EXCLUDED_DEVICES+set} ]]; then
    FEATURE_EXCLUDED_DEVICES=$(curl -q -fsS --max-time 12 -H 'X-Player: conductor' \
        "$base/api/v2/memory/$live/feature-excluded.txt" | tr -s '\r\n\t' '   ')
fi
excluded=$FEATURE_EXCLUDED_DEVICES
work=${1:?Supply a private runtime directory}
mkdir -p "$work"
exec 9>"$work/lock"
flock -n 9
cd "$work"
tab=$'\t'

get() { curl -q -fsS --max-time 12 -H 'X-Player: conductor' "$1" -o "$2"; }
put() {
    curl -q -fsS --max-time 12 -X PUT -H 'X-Player: conductor' \
        -H 'Content-Type: text/plain' --data-binary "@$2" "$1" -o /dev/null
}
publish() {
    put "$1" "$2" && get "$1" readback && cmp -s "$2" readback
}
retry_publish() {
    until publish "$1" "$2"; do
        printf '%s MEMORY 기록 재시도 %s\n' "$(date '+%F %H:%M')" "${1##*/}" >&2
        sleep 5
    done
}
probe_for() {
    case "$1" in
        30) printf '%s\n' 'support /v1/notifications' ;;
        39|42|54|56) printf '%s\n' 'support /v1/workspace' ;;
        130|350) printf '%s\n' 'support /v1/account/links' ;;
        147) printf '%s\n' 'support /v1/vpn/state' ;;
        125|349|370) printf '%s\n' 'support /v1/account' ;;
        126|351) printf '%s\n' 'support /v1/account/providers' ;;
        369|371|372) printf '%s\n' 'support /v1/workspace' ;;
        375) printf '%s\n' 'support /v1/info' ;;
        379) printf '%s\n' 'support /v1/vpn/state' ;;
        236) printf '%s\n' 'records /v1/records?key=conductor-feature-verification' ;;
        *) return 1 ;;
    esac
}
guest() {
    local device=$1 command=$2
    if [[ $device == "$physical" ]]; then
        timeout -k 2 15 ssh -o BatchMode=yes -o ConnectTimeout=5 "$device" "$command"
    else
        timeout -k 2 15 ssh -o BatchMode=yes -o ConnectTimeout=5 "$vm_host" \
            "CDL_VM_ROOT='$CDL_BUILD_ROOT/controller-vm' CDL_VM_USER='$(cdl_fleet user "$device")' sh '$CDL_BUILD_WORKTREE/hack/controller/measure/vm.sh' '$(cdl_fleet identity "$device")' '$command'"
    fi
}
graphs() {
    local passes=$1 delta
    while :; do
        if get "$base/raw/memory/$live/graphs.tsv" graphs.before; then
            delta=$(awk -F '\t' '$2 == "실검증 통과 칸" {print $4}' graphs.before)
            # The journal is cumulative. Only a new exact pass reduces the pending count.
            # 983 and 1325 are the starting graph values verified against the prior lane.
            if [[ $delta =~ ^[0-9]+$ ]] && (( delta >= 983 && delta <= 983 + passes )) &&
                awk -F '\t' -v OFS="$tab" -v passes="$passes" '
                    $2 == "실검증 통과 칸" { $4 = 983 + passes; count++ }
                    $2 == "미검증 기능표" { $4 = 1325 - passes; count++ }
                    { print }
                    END { if (count != 2) exit 1 }
                ' graphs.before > graphs.next &&
                get "$base/raw/memory/$live/graphs.tsv" graphs.latest &&
                cmp -s graphs.before graphs.latest &&
                put "$base/api/v2/memory/$live/graphs.tsv" graphs.next &&
                get "$base/raw/memory/$live/graphs.tsv" graphs.check &&
                awk -F '\t' -v passes="$passes" '
                    $2 == "실검증 통과 칸" && $4 == 983 + passes { count++ }
                    $2 == "미검증 기능표" && $4 == 1325 - passes { count++ }
                    END { exit count != 2 }
                ' graphs.check; then
                printf '%s graphs.tsv 검증 처리=%d\n' "$(date '+%F %H:%M')" "$processed" >> events.log
                return
            fi
        fi
        printf '%s graphs.tsv 병합 재시도\n' "$(date '+%F %H:%M')" >&2
        sleep 5
    done
}
status_log() {
    {
        printf '마지막 성공 %s\t처리 %d\t통과 %d\t실패 %d\n' "$last_success" "$processed" "$passed" "$failed"
        cat events.log
    } > status.next
    mv status.next status.log
    retry_publish "$files/worker.log" status.log
}

get "$files/pending.tsv" pending.tsv
get "$files/results.tsv" results.tsv
printf '기기\t행\t범위\t기능\t분류\t원본 판정\t사유\n' > visual.tsv
cp visual.tsv deferred.tsv
: > probes.tsv
while IFS="$tab" read -r device row scope feature class original; do
    [[ $row =~ ^[0-9]+$ ]] || continue
    source_line="$device$tab$row$tab$scope$tab$feature$tab$class$tab$original"
    [[ -n $(cdl_fleet alias "$device") ]] || exit 2
    case "$scope:$feature:$original" in
        화면:*|콘솔\ 메뉴·동작:*|시스템\ 메뉴:*|원격\ 데스크톱:*|*화면\ 확인:*|*1080p\ 미검증*)
            printf '%s\t육안 판정 필요\n' "$source_line" >> visual.tsv
            continue ;;
    esac
    if [[ " $excluded " == *" $device "* ]]; then
        printf '%s\t다른 차선 사용 기기 제외\n' "$source_line" >> deferred.tsv
    elif probe=$(probe_for "$row"); then
        printf '%s\t%s\n' "$source_line" "$probe" >> probes.tsv
    else
        printf '%s\t독립 시험 절차 필요\n' "$source_line" >> deferred.tsv
    fi
done < pending.tsv
sort -s -t "$tab" -k1,1 -k7,7 -k2,2n -o probes.tsv probes.tsv
retry_publish "$files/visual.tsv" visual.tsv
retry_publish "$files/deferred.tsv" deferred.tsv

: > events.log
read -r processed passed failed < <(awk -F '\t' '
    $5 ~ /^worker / { n++; if ($5 ~ /^worker 통과 /) p++; if ($5 ~ /^worker 실패 /) f++ }
    END { print n+0,p+0,f+0 }
' results.tsv)
last_success=$(awk -F '\t' '$5 ~ /^worker 통과 / {stamp=$1} END {if (stamp) print stamp; else print "미확인"}' results.tsv)
status_log
while IFS="$tab" read -r device row scope feature class original probe; do
    if awk -F '\t' -v d="$device" -v r="$row" '
        $2 == r && $3 == d && $5 ~ /^worker / { seen=1 }
        END {exit !seen}
    ' results.tsv; then continue; fi
    read -r kind endpoint <<< "$probe"
    curl_cmd=curl
    [[ $(cdl_fleet platform "$device") != windows ]] || curl_cmd=curl.exe
    command="$curl_cmd -sS --max-time 8 -w \"\\n%{http_code}:%{time_total}\" http://127.0.0.1:17832$endpoint"
    rc=0
    guest "$device" "$command" </dev/null > response 2> probe.err || rc=$?
    tr -d '\r' < response > clean
    timing=$(tail -n 1 clean)
    status=${timing%%:*}
    stamp=$(date '+%F %H:%M')
    if (( rc != 0 )) || [[ $status != 200 ]] ||
        ! sed '$d' clean | jq -e 'type | IN("object","array","null")' >/dev/null 2>&1; then
        verdict=실패
        failed=$((failed + 1))
    elif [[ $kind == records ]] && sed '$d' clean | jq -es 'length == 1' >/dev/null; then
        verdict=통과
        passed=$((passed + 1))
        last_success=$stamp
    else
        verdict=부분
    fi
    get "$files/results.tsv" results.tsv
    printf '%s\t%s\t%s\t%s\tworker %s ssh=%d http=%s\n' \
        "$stamp" "$row" "$device" "$command" "$verdict" "$rc" "${timing:-000}" >> results.tsv
    retry_publish "$files/results.tsv" results.tsv
    processed=$((processed + 1))
    if (( processed % 20 == 0 )); then graphs "$passed"; fi
    status_log
    sleep 2
done < probes.tsv
graphs "$passed"
status_log
