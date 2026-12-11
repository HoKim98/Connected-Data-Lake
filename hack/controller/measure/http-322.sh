#!/bin/sh
# Usage: http-322.sh local|ubuntu|windows|macos|windows-arm64|ubuntu-arm64|desktop-h-preview
# PHYSICAL_JUMP optionally selects an SSH jump host for the physical console.
set -eu

device=${1:?Supply a device name}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
vm_host=${VM_HOST-datax-u2-1-b}

guest() {
    if [ -n "$vm_host" ]; then
        escaped=$(printf '%s' "$1" | sed "s/'/'\\\\''/g")
        ssh -o BatchMode=yes -o ConnectTimeout=15 "$vm_host" \
            "sh /mnt/build/worktrees/conductor/hack/controller/measure/vm.sh '$device' '$escaped'"
    else
        sh "$here/vm.sh" "$device" "$1"
    fi
}

encode() {
    iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n'
}

physical() {
    command="powershell.exe -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $1"
    if [ -n "${PHYSICAL_JUMP-}" ]; then
        set -- -J "$PHYSICAL_JUMP"
    else
        set --
    fi
    ssh -o BatchMode=yes -o ConnectTimeout=15 "$@" desktop-h-preview "$command"
}

case "$device" in
    local|ubuntu|ubuntu-arm64|macos)
        if [ "$device" = local ]; then
            set -- sh -s
        else
            set -- guest 'sh -s'
        fi
        "$@" <<'UNIX'
set -eu
probe() {
    name=$1
    shift
    curl --silent --show-error --connect-timeout 3 --max-time 5 --output /dev/null \
        --dump-header - --write-out "$name %{http_code} %{time_total}\n" "$@" |
        tr -d '\r' | awk -v name="$name" '
            tolower($1) == "access-control-max-age:" { ttl=$2 }
            $1 == name { print $0, (ttl == "" ? "-" : ttl) }
        '
}
origin='Origin: https://console.mobilex.kr'
url=http://127.0.0.1:17832
for run in $(seq 1 20); do
    probe preflight -X OPTIONS -H "$origin" -H 'Access-Control-Request-Method: POST' \
        -H 'Access-Control-Request-Headers: content-type' "$url/v1/account"
    probe other-origin -X OPTIONS -H 'Origin: https://other.example' \
        -H 'Access-Control-Request-Method: POST' "$url/v1/account"
    probe absent -H "$origin" "$url/v1/opt322-unregistered"
done
UNIX
        ;;
    windows|windows-arm64|desktop-h-preview)
        probe=$(cat <<'WINDOWS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Probe($name, $arguments) {
    $lines = & curl.exe --silent --show-error --connect-timeout 3 --max-time 5 --output NUL --dump-header - --write-out "$name %{http_code} %{time_total}\n" @arguments
    if ($LASTEXITCODE -ne 0) { throw "curl exit $LASTEXITCODE" }
    $ttl = $lines | Where-Object { $_ -match '^access-control-max-age:' }
    $ttl = if ($ttl) { ($ttl -split ':', 2)[1].Trim() } else { '-' }
    $sample = $lines | Where-Object { $_ -like "$name *" }
    "$sample $ttl"
}
$origin = 'Origin: https://console.mobilex.kr'
$url = 'http://127.0.0.1:17832'
foreach ($run in 1..20) {
    Probe 'preflight' @('-X', 'OPTIONS', '-H', $origin, '-H', 'Access-Control-Request-Method: POST', '-H', 'Access-Control-Request-Headers: content-type', "$url/v1/account")
    Probe 'other-origin' @('-X', 'OPTIONS', '-H', 'Origin: https://other.example', '-H', 'Access-Control-Request-Method: POST', "$url/v1/account")
    Probe 'absent' @('-H', $origin, "$url/v1/opt322-unregistered")
}
WINDOWS
)
        if [ "$device" != desktop-h-preview ]; then
            encoded=$(printf '%s\n' "$probe" | encode)
            guest "powershell.exe -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $encoded"
            exit
        fi

        task=ConductorLane322Http$$
        prefix='$ErrorActionPreference="Stop"; $ProgressPreference="SilentlyContinue";'
        prefix="$prefix \$root=Join-Path \$env:USERPROFILE 'Desktop\Agents\conductor-322-http-$$';"
        runner=$(cat <<'WINDOWS'
Add-Type -AssemblyName System.Windows.Forms
try {
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $console = & query.exe session | Where-Object { $_ -match ('^\s*>?console\s+\S+\s+' + $session + '\s+') }
    $screen = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    if (!$console -or "$($screen.Width)x$($screen.Height)" -ne '1920x1080') {
        throw "Expected the active 1920x1080 physical console, got session $session ($screen)"
    }
    "console $session $($screen.Width)x$($screen.Height)" | Set-Content -Encoding ASCII (Join-Path $root 'samples.txt')
    & ([ScriptBlock]::Create([IO.File]::ReadAllText((Join-Path $root 'probe.ps1')))) |
        Add-Content -Encoding ASCII (Join-Path $root 'samples.txt')
} catch {
    $_ | Out-String > (Join-Path $root 'error.txt')
} finally {
    New-Item -ItemType File (Join-Path $root 'done') | Out-Null
}
WINDOWS
)
        encoded_action=$(printf '%s\n' "$prefix & ([ScriptBlock]::Create([IO.File]::ReadAllText((Join-Path \$root 'runner.ps1'))))" | encode)
        cleanup() {
            encoded_cleanup=$(printf '%s\n' "$prefix Stop-ScheduledTask -TaskName '$task' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName '$task' -Confirm:\$false -ErrorAction SilentlyContinue; Remove-Item -LiteralPath \$root -Recurse -Force -ErrorAction SilentlyContinue" | encode)
            physical "$encoded_cleanup" >/dev/null 2>&1 || :
        }
        encoded_setup=$(printf '%s\n' "$prefix New-Item -ItemType Directory \$root | Out-Null; foreach (\$name in @('probe.ps1','runner.ps1')) { [IO.File]::WriteAllBytes((Join-Path \$root \$name), [Convert]::FromBase64String([Console]::ReadLine())) }; \$action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $encoded_action'; \$principal=New-ScheduledTaskPrincipal -UserId \$env:USERNAME -LogonType Interactive; Register-ScheduledTask -TaskName '$task' -Action \$action -Principal \$principal | Out-Null; Start-ScheduledTask -TaskName '$task'" | encode)
        trap cleanup EXIT
        {
            printf '%s\n' "$probe" | base64 | tr -d '\n'
            printf '\n'
            printf '%s\n' "$prefix $runner" | base64 | tr -d '\n'
            printf '\n'
        } | physical "$encoded_setup"
        encoded_read=$(printf '%s\n' "$prefix if (Test-Path (Join-Path \$root 'done')) { if (Test-Path (Join-Path \$root 'error.txt')) { Get-Content (Join-Path \$root 'error.txt'); exit 1 }; Get-Content (Join-Path \$root 'samples.txt') }" | encode)
        for attempt in $(seq 1 25); do
            samples=$(physical "$encoded_read") || {
                printf '%s\n' "$samples" >&2
                exit 1
            }
            if [ -n "$samples" ]; then
                printf '%s\n' "$samples"
                exit
            fi
            sleep 2
        done
        exit 1
        ;;
    *)
        printf 'Unknown device: %s\n' "$device" >&2
        exit 2
        ;;
esac
