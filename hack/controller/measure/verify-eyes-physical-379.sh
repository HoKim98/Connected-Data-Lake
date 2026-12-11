#!/bin/sh
set -eu
output=$1
shift
device=desktop-h-preview
name=conductor-379-$$
task=ConductorEyes379-$$
directory=$(printf 'C:\\Users\\user\\Desktop\\Agents\\%s' "$name")
upload="C:/Users/user/Desktop/Agents/$name"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
bin=$output.exe
remote() {
    ssh -o BatchMode=yes -o ConnectTimeout=8 "$device" "$1" </dev/null
}
cleanup() {
    rm -f "$bin" "${bin%.exe}.pdb" "$output.bmp" "$output.steps"
    remote "schtasks /delete /tn $task /f & if exist $directory rmdir /s /q $directory & if exist $directory exit /b 1 & exit /b 0" >/dev/null 2>&1
}
linker=$(rustc +stable --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
rustc +stable --edition=2024 --target=x86_64-pc-windows-msvc -C "linker=$linker" \
    -C panic=abort -C opt-level=3 -C lto=fat -C link-arg=/nodefaultlib:msvcrt \
    -C link-arg=/entry:WinMainCRTStartup -C link-arg=/subsystem:windows \
    -C "link-arg=$repo/target/conductor/lane356/winlibs/vcruntime.lib" \
    "$here/verify-eyes-379.rs" -o "$bin"
remote 'query session' | grep -Ei '^[[:space:]]*>?console[[:space:]]+user[[:space:]]+[0-9]+[[:space:]]+Active'
trap cleanup 0
trap 'exit 1' HUP INT TERM
remote "mkdir $directory"
printf '%s\n' "$@" > "$output.steps"
scp -q -o BatchMode=yes "$bin" "$device:$upload/eyes.exe"
scp -q -o BatchMode=yes "$output.steps" "$device:$upload/steps.txt"
remote "schtasks /create /sc once /st 00:00 /ru user /it /tn $task /tr \"$directory\eyes.exe $directory\""
remote "schtasks /run /tn $task"

for step do
    label=${step%%:*}
    n=0
    until scp -q -o BatchMode=yes "$device:$upload/$label.bmp" "$output.bmp" 2>/dev/null; do
        n=$((n+1))
        if [ "$n" -ge 12 ]; then
            remote "schtasks /query /tn $task /fo LIST /v" >&2
            exit 1
        fi
        sleep 2
    done
    result=$output-$label.png
    convert "$output.bmp" "$result"
    [ "$(identify -format '%wx%h' "$result")" = 1920x1080 ]
    printf '%s\t%s\t%s\t1920x1080\n' "$device" "$label" "$result"
done
