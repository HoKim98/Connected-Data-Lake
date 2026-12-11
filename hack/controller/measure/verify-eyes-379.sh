#!/bin/sh
# Usage: verify-eyes-379.sh DEVICE OUTPUT_PREFIX [NAME[:X:Y] ...]
# VM steps use QMP input and screendump. The physical helper runs on the KVM console.
set -eu

device=${1:?Supply a device name}
output=${2:?Supply an output prefix}
shift 2
[ "$#" -gt 0 ] || set -- initial
vm_host=${VM_HOST:-datax-u2-1-b}
settle=${VERIFY_EYES_SETTLE:-2}
case "$settle" in [1-9]|1[0-5]) ;; *) exit 2 ;; esac
case "$device" in
    ubuntu) machine=ubuntu26.04 ;;
    ubuntu-arm64) machine=ubuntu26.04-arm64 ;;
    macos) machine=macos15 ;;
    windows) machine=windows11 ;;
    windows-arm64) machine=windows11-arm64 ;;
    desktop-h-preview) machine= ;;
    *) exit 2 ;;
esac

for step do
    case "$step" in
        ''|*[!a-zA-Z0-9_:-]*) exit 2 ;;
    esac
done

if [ -z "$machine" ]; then
    exec sh "${0%/*}/verify-eyes-physical-379.sh" "$output" "$@"
fi

prefix=lane379-$device-$$
remote_dir=/mnt/build/cdl-scratch/controller/main-scratch/shot
cleanup() {
    ssh -o BatchMode=yes -o ConnectTimeout=8 "$vm_host" "sh -c 'rm -f $remote_dir/$prefix-*.png'" </dev/null
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

remote_status=0
ssh -o BatchMode=yes -o ConnectTimeout=8 "$vm_host" sh -s -- "$machine" "$prefix" "$settle" "$@" <<'REMOTE' || remote_status=$?
set -eu
machine=$1
monitor=/mnt/build/connected-data-lake/target/controller-vm/$machine/monitor
prefix=/mnt/build/cdl-scratch/controller/main-scratch/shot/$2
settle=$3
shift 3
send() {
    reply=$({
        printf '{"execute":"qmp_capabilities"}\n%s\n' "$1"
        if [ "$machine" = windows11-arm64 ]; then sleep 1; fi
    } | timeout 12 socat -t 8 - "UNIX-CONNECT:$monitor")
    if ! printf '%s\n' "$reply" | jq -es '([.[] | select(has("return"))] | length) == 2' >/dev/null; then
        printf '%s\n' "$reply" >&2
        return 1
    fi
}
capture_status=0
for step do
    label=${step%%:*}
    shot="{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"$prefix-$label.png\",\"format\":\"png\"}}"
    if [ "$step" != "$label" ]; then
        coords=${step#*:}
        x=${coords%:*}
        y=${coords#*:}
        case "$x:$y" in *[!0-9:]*|:*|*:) exit 2 ;; esac
        [ "$x" -lt 1920 ] && [ "$y" -lt 1080 ] || exit 2
        if [ "$machine" = ubuntu26.04-arm64 ]; then
            sh /mnt/build/worktrees/conductor/hack/controller/measure/vm.sh ubuntu-arm64 \
                "export DISPLAY=:0; if command -v xdotool >/dev/null; then xdotool mousemove $x $y click 1; else LD_LIBRARY_PATH=/tmp/conductor-lane358-arm64-xdotool/usr/lib/aarch64-linux-gnu /tmp/conductor-lane358-arm64-xdotool/usr/bin/xdotool mousemove $x $y click 1; fi" </dev/null
        else
            x=$((x * 32767 / 1919))
            y=$((y * 32767 / 1079))
            down="{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"abs\",\"data\":{\"axis\":\"x\",\"value\":$x}},{\"type\":\"abs\",\"data\":{\"axis\":\"y\",\"value\":$y}},{\"type\":\"btn\",\"data\":{\"down\":true,\"button\":\"left\"}}]}}"
            up='{"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"down":false,"button":"left"}}]}}'
            if [ "$machine" = windows11-arm64 ]; then
                reply=$({
                    printf '%s\n' '{"execute":"qmp_capabilities"}' "$down"
                    sleep .2
                    printf '%s\n' "$up"
                    sleep "$settle"
                    printf '%s\n' "$shot"
                    sleep 2
                } | timeout 25 socat -t 8 - "UNIX-CONNECT:$monitor") || capture_status=1
                if ! printf '%s\n' "$reply" | jq -es '([.[] | select(has("return"))] | length) == 4' >/dev/null; then
                    printf '%s: %s\n' "$label" "$reply" >&2
                    capture_status=1
                fi
                continue
            fi
            send "$down"
            sleep 0.1
            send "$up"
        fi
        sleep "$settle"
    fi
    send "$shot"
done
exit "$capture_status"
REMOTE

for step do
    label=${step%%:*}
    image=$output-$label.png
    if ! scp -q -o BatchMode=yes -o ConnectTimeout=8 "$vm_host:$remote_dir/$prefix-$label.png" "$image"; then
        remote_status=1
        continue
    fi
    printf '%s\t%s\t%s\t%s\n' "$device" "$label" "$image" "$(identify -format '%wx%h' "$image")"
done
exit "$remote_status"
