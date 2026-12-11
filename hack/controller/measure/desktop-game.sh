#!/bin/sh
# usage: desktop-game.sh RUN [WEBSOCKET_URL]
# With no URL, focus the 1920x1080 viewer before the probe runs.
# VM_HOST optionally runs the existing vm.sh on the VM host.
# VIDEO_DECODER optionally names FFmpeg on Windows for native video viewing.
# INPUT_INTERVAL_MS optionally sets the base spacing between test inputs.
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
run=${1:?Supply an artifact directory name}
endpoint=${2:-}
case "$run" in
    *[!a-zA-Z0-9_-]*) printf '%s\n' 'Use letters, digits, underscores or hyphens for RUN.' >&2; exit 2 ;;
esac
if [ "$#" -gt 2 ]; then exit 2; fi

vm() {
    if [ -n "${VM_HOST:-}" ]; then
        # Keep the command argument intact through the host shell.
        quoted=$(printf '%s' "$2" | sed "s/'/'\\\\''/g")
        ssh -o BatchMode=yes "$VM_HOST" "sh /mnt/build/worktrees/conductor/hack/controller/measure/vm.sh '$1' '$quoted'"
    else
        sh "$here/vm.sh" "$@"
    fi
}

windows() {
    encoded=$(printf '%s' "\$ProgressPreference='SilentlyContinue'; $1" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')
    vm windows "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
}

out=$root/target/conductor/desktop-measure/$run
mkdir -p "$(dirname "$out")"
mkdir "$out"
rustc +stable --edition 2024 -D warnings -O -C panic=abort "$here/desktop-pattern.rs" -o "$out/pattern"
source_dir=target/conductor/desktop-$run
guest_dir="\$env:USERPROFILE + '\\target\\conductor\\desktop-$run'"
task=ConductorDesktop-$run
source_pid=
source_created=
guest_created=

cleanup() {
    if [ -n "$source_created" ]; then
        vm ubuntu "if [ -f '$source_dir/pid' ]; then kill -TERM \$(cat '$source_dir/pid') 2>/dev/null || true; fi; rm -f '$source_dir/pattern' '$source_dir/pid'; rmdir '$source_dir'" </dev/null || :
    fi
    if [ -n "$source_pid" ]; then wait "$source_pid" || :; fi
    if [ -n "$guest_created" ]; then
        windows "\$d=$guest_dir; Stop-ScheduledTask -TaskName '$task' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName '$task' -Confirm:\$false -ErrorAction SilentlyContinue; Remove-Item -LiteralPath \$d -Recurse -Force -ErrorAction SilentlyContinue" </dev/null || :
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

vm ubuntu "umask 077 && mkdir -p target/conductor && mkdir '$source_dir'" </dev/null
source_created=1
vm ubuntu "umask 077 && cat > '$source_dir/pattern' && chmod 700 '$source_dir/pattern'" < "$out/pattern"
windows "\$ErrorActionPreference='Stop'; \$d=$guest_dir; New-Item -ItemType Directory -Path \$d -ErrorAction Stop | Out-Null"
guest_created=1
base64 "$here/desktop-windows.ps1" |
    windows "\$ErrorActionPreference='Stop'; \$d=$guest_dir; [IO.File]::WriteAllBytes((Join-Path \$d 'measure.ps1'),[Convert]::FromBase64String((\$input -join '')))"
jq -nc --arg websocket "$endpoint" --arg decoder "${VIDEO_DECODER:-ffmpeg.exe}" \
    --argjson x "${VIEW_X:-0}" --argjson y "${VIEW_Y:-0}" --argjson interval "${INPUT_INTERVAL_MS:-500}" \
    '{websocket:$websocket,decoder:$decoder,x:$x,y:$y,interval:$interval}' |
    windows "\$ErrorActionPreference='Stop'; \$d=$guest_dir; \$input | Set-Content -Encoding ASCII (Join-Path \$d 'config.json')"

vm ubuntu "echo \$\$ > '$source_dir/pid'; DISPLAY=:0 exec '$source_dir/pattern'" </dev/null > "$out/source.log" 2>&1 &
source_pid=$!
for retry in $(seq 1 20); do
    if grep -q '^READY 1920x1080' "$out/source.log"; then break; fi
    if ! kill -0 "$source_pid" 2>/dev/null; then break; fi
    sleep 1
done
grep -q '^READY 1920x1080' "$out/source.log" || { cat "$out/source.log" >&2; exit 1; }

windows "\$ErrorActionPreference='Stop'; \$d=$guest_dir; \$script=Join-Path \$d 'measure.ps1'; \$arguments='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"'+\$script+'\"'; \$action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument \$arguments; Register-ScheduledTask -TaskName '$task' -Action \$action -User \$env:USERNAME -RunLevel Limited | Out-Null; Start-ScheduledTask -TaskName '$task'"
fetch_image() {
    windows "\$d=$guest_dir; \$path=Join-Path \$d '$1'; if(Test-Path \$path) { [Convert]::ToBase64String([IO.File]::ReadAllBytes(\$path)) }" </dev/null > "$out/image.b64"
    tr -d '\r\n' < "$out/image.b64" | base64 -d > "$out/$1"
    rm "$out/image.b64"
    [ -s "$out/$1" ] || { rm "$out/$1"; return 1; }
}
for retry in $(seq 1 70); do
    result=$(windows "\$d=$guest_dir; if (Test-Path (Join-Path \$d 'result.json')) { Get-Content -Raw (Join-Path \$d 'result.json') } elseif (Test-Path (Join-Path \$d 'error.txt')) { Get-Content -Raw (Join-Path \$d 'error.txt'); exit 1 }" </dev/null) || {
        status=$?
        if [ "$status" -eq 255 ]; then
            sleep 4
            continue
        fi
        printf '%s\n' "$result" >&2
        fetch_image screen.png || :
        fetch_image viewport.png || :
        exit 1
    }
    if [ -n "$(printf '%s' "$result" | tr -d '\r\n')" ]; then
        printf '%s\n' "$result" | jq -e . > "$out/result.json"
        for file in screen.png viewport.png; do
            fetch_image "$file"
        done
        printf '%s\n' "$out/result.json" "$out/screen.png"
        [ "$(grep -c '^INPUT ' "$out/source.log")" -eq 100 ]
        jq -e '.input_samples == 100' "$out/result.json" > /dev/null
        exit 0
    fi
    sleep 4
done
printf '%s\n' 'Windows benchmark timed out.' >&2
exit 1
