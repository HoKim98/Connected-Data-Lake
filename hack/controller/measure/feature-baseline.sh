#!/bin/sh
# Usage: feature-baseline.sh ubuntu|ubuntu-arm64|macos|windows|windows-arm64|desktop-h-preview
# VM_HOST selects the build host that runs the existing VM SSH helper.
set -eu

device=${1:?Supply a device name}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
vm_host=${VM_HOST-datax-u2-1-b}

guest() {
    if [ "$device" = desktop-h-preview ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=15 "$device" "$1"
    elif [ -n "$vm_host" ]; then
        escaped=$(printf '%s' "$1" | sed "s/'/'\\\\''/g")
        ssh -o BatchMode=yes -o ConnectTimeout=15 "$vm_host" \
            "sh /mnt/build/worktrees/conductor/hack/controller/measure/vm.sh '$device' '$escaped'"
    else
        sh "$here/vm.sh" "$device" "$1"
    fi
}

case "$device" in
    ubuntu|ubuntu-arm64|macos)
        guest 'sh -s' <<'UNIX'
set -eu
export LC_ALL=C
pid=$(ps -ax -o pid= -o args= | awk '$2 ~ /(^|\/)wasm-direct-controller(-[[:xdigit:]]+)?$/ {print $1; exit}')
if [ -n "$pid" ]; then
    snapshot() {
        ps -p "$1" -o time= -o rss= | awk -v pid="$1" 'NF {print "resident", pid, $1, $2}'
    }
    snapshot "$pid"
    sleep 60
    snapshot "$pid"
else
    printf '%s\n' 'resident unavailable'
fi
probe() {
    name=$1
    shift
    status=0
    measurement=$(curl --silent --show-error --location --connect-timeout 8 --max-time 30 \
        --output /dev/null --write-out '%{http_code} %{time_starttransfer} %{time_total} %{size_download}' "$@") || status=$?
    printf '%s %s %s\n' "$name" "$measurement" "$status"
}
local_url=http://127.0.0.1:17832
for run in 1 2 3 4 5; do
    probe http-api "$local_url/v1/info"
    probe telemetry "$local_url/v1/telemetry"
    probe routing "$local_url/v1/routing"
    probe account "$local_url/v1/account"
    probe account-links "$local_url/v1/account/links"
    probe account-providers "$local_url/v1/account/providers"
    probe workspace "$local_url/v1/workspace"
    probe notifications "$local_url/v1/notifications"
    probe dashboards "$local_url/v1/dashboards"
    probe mounts "$local_url/v1/mounts"
    probe file-browser --get --data-urlencode "path=$HOME" "$local_url/v1/files"
    probe vpn-pairs "$local_url/v1/vpn/pairs"
    probe vpn-status "$local_url/v1/vpn/state"
    probe console-document https://console.mobilex.kr/
    probe console-config https://console.mobilex.kr/config.json
    probe update-manifest https://get.mobilex.kr/downloads/manifest.json
    probe installers https://get.mobilex.kr/downloads/installers.tsv
done
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) installer=wasm-direct-installer-linux-ubuntu-26.04-amd64.deb ;;
    Linux:aarch64) installer=wasm-direct-installer-linux-ubuntu-26.04-arm64.deb ;;
    Darwin:x86_64) installer=wasm-direct-installer-macos-x86_64.pkg ;;
    *) exit 2 ;;
esac
probe public-download "https://get.mobilex.kr/downloads/$installer"
UNIX
        ;;
    windows|windows-arm64|desktop-h-preview)
        encoded=$(iconv -f UTF-8 -t UTF-16LE <<'WINDOWS' | base64 | tr -d '\n'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$process = Get-Process -Name 'wasm-direct-controller*' -ErrorAction SilentlyContinue |
    Sort-Object CPU -Descending | Select-Object -First 1
function Snapshot($process) {
    $process.Refresh()
    if (!$process.HasExited) {
        [string]::Format([cultureinfo]::InvariantCulture, 'resident {0} {1:F6} {2}', $process.Id, $process.CPU, [math]::Floor($process.WorkingSet64 / 1KB))
    }
}
if ($process) {
    Snapshot $process
    Start-Sleep -Seconds 60
    Snapshot $process
} else {
    'resident unavailable'
}
function Probe($name, $url) {
    $measurement = & curl.exe --silent --show-error --location --connect-timeout 8 --max-time 30 --output NUL --write-out '%{http_code} %{time_starttransfer} %{time_total} %{size_download}' $url
    "$name $measurement $LASTEXITCODE"
}
$localUrl = 'http://127.0.0.1:17832'
$homePath = [uri]::EscapeDataString($env:USERPROFILE)
foreach ($run in 1..5) {
    Probe 'http-api' "$localUrl/v1/info"
    Probe 'telemetry' "$localUrl/v1/telemetry"
    Probe 'routing' "$localUrl/v1/routing"
    Probe 'account' "$localUrl/v1/account"
    Probe 'account-links' "$localUrl/v1/account/links"
    Probe 'account-providers' "$localUrl/v1/account/providers"
    Probe 'workspace' "$localUrl/v1/workspace"
    Probe 'notifications' "$localUrl/v1/notifications"
    Probe 'dashboards' "$localUrl/v1/dashboards"
    Probe 'mounts' "$localUrl/v1/mounts"
    Probe 'file-browser' "$localUrl/v1/files?path=$homePath"
    Probe 'vpn-pairs' "$localUrl/v1/vpn/pairs"
    Probe 'vpn-status' "$localUrl/v1/vpn/state"
    Probe 'console-document' 'https://console.mobilex.kr/'
    Probe 'console-config' 'https://console.mobilex.kr/config.json'
    Probe 'update-manifest' 'https://get.mobilex.kr/downloads/manifest.json'
    Probe 'installers' 'https://get.mobilex.kr/downloads/installers.tsv'
}
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
Probe 'public-download' "https://get.mobilex.kr/downloads/wasm-direct-installer-windows-11-$arch.exe"
WINDOWS
        )
        guest "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
        ;;
    *)
        printf 'Unknown device: %s\n' "$device" >&2
        exit 2
        ;;
esac
