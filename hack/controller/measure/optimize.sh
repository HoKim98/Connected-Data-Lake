#!/bin/sh
# Usage: optimize.sh ubuntu|ubuntu-arm64|macos|windows|windows-arm64|desktop-h-preview
# VM_HOST selects the host running vm.sh. MANIFEST overrides the public manifest.
# MEASURE_IDS limits a rerun to comma-separated feature IDs.
# STAGE_SAMPLES supplies events recorded on the same device and executable:
# each line is device, SHA-256, feature ID, stage, monotonic milliseconds (TSV).
# The fixture writes the verified stage after checking the scenario outcome.
# Results go to stdout. Remote errors and the physical console check go to stderr.
set -eu
export LC_ALL=C

device=${1:?Supply a device name}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# The builder, the origins, the VMs and the devices come from MEMORY (site.sh);
# no device, host or origin is written here (master 2026-12-11T06:49:50Z).
. "$here/site.sh"
vm_host=${VM_HOST-${CDL_BUILDER:?}}
table="$here/features.tsv"
release=${CDL_RELEASE_ORIGIN:?}
console=${CDL_CONSOLE_ORIGIN:?}
minimum=2026.11.590.0
kind=$(cdl_fleet kind "$device")
vm_folder=$(cdl_fleet identity "$device")
vm_user=$(cdl_fleet user "$device")

guest() {
    if [ "$kind" = physical ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=15 "$device" "$1"
    elif [ -n "$vm_host" ]; then
        escaped=$(printf '%s' "$1" | sed "s/'/'\\\\''/g")
        ssh -o BatchMode=yes -o ConnectTimeout=15 "$vm_host" \
            "CDL_VM_ROOT='$CDL_BUILD_ROOT/controller-vm' CDL_VM_USER='$vm_user' sh '$CDL_BUILD_WORKTREE/hack/controller/measure/vm.sh' '$vm_folder' '$escaped'"
    else
        CDL_VM_ROOT=$CDL_BUILD_ROOT/controller-vm CDL_VM_USER=$vm_user sh "$here/vm.sh" "$vm_folder" "$1"
    fi
}

encode() {
    iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n'
}

platform=$(cdl_fleet platform "$device")
arch=$(cdl_fleet arch "$device")
# The installer a device takes follows its own OS release and architecture.
case "$platform" in
    linux) installer=wasm-direct-installer-linux-$(guest '. /etc/os-release && printf "%s-%s" "$ID" "$VERSION_ID"')-$(guest 'dpkg --print-architecture').deb ;;
    macos) installer=wasm-direct-installer-macos-$arch.pkg ;;
    windows) installer=wasm-direct-installer-windows-11-$arch.exe ;;
    *) printf 'Unknown device: %s\n' "$device" >&2; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf -- "$work"; cdl_site_close' EXIT
trap 'exit 130' HUP INT TERM
if [ -n "${MEASURE_IDS-}" ]; then
    awk -F '\t' -v ids="$MEASURE_IDS" '
        BEGIN { n = split(ids, list, ","); for (i = 1; i <= n; i++) wanted[list[i]] = 1 }
        NR == 1 || $1 in wanted { print; delete wanted[$1] }
        END { if (length(wanted)) exit 1 }
    ' "$table" > "$work/features"
    table="$work/features"
fi
resident=0
if awk -F '\t' '$2 == "resident" { found=1 } END { exit !found }' "$table"; then resident=1; fi
if [ -n "${MANIFEST-}" ]; then
    cp "$MANIFEST" "$work/manifest"
else
    curl -fsS --max-time 15 "$release/downloads/manifest.json" -o "$work/manifest"
fi
jq -er --arg platform "$platform" --arg arch "$arch" --arg minimum "$minimum" --arg release "$release" '
    def version: split(".") | map(tonumber);
    [.[] | select(.kind == "wasm-direct-controller" and .platform == $platform and .arch == $arch)
      | select((.version | version) >= ($minimum | version))
      | select(.sha256 | test("^[a-f0-9]{64}$"))
      | select(.url == ($release + "/downloads/blobs/" + .sha256 + ".blob"))]
    | sort_by(.version | version) | last | [.version,.sha256,.url] | @tsv
' "$work/manifest" > "$work/release"
tab=$(printf '\t')
IFS="$tab" read -r version sha blob < "$work/release"

awk -F '\t' -v OFS='\t' -v release="$release" -v console="$console" \
    -v installer="$release/downloads/$installer" -v blob="$blob" '
    $2 ~ /^(get|options|home|download|blob|file|part|export|winget_search|winget_manifest)$/ {
        if ($3=="installer") $3=installer
        else if ($3=="controller_blob") $3=blob
        else {
            sub(/^local\//, "http://127.0.0.1:17832/", $3)
            sub(/^console\//, console "/", $3)
            sub(/^release\//, release "/", $3)
        }
        print $1,$2,$3
    }
' "$table" > "$work/http"

unix_probe() {
    {
        printf 'expected=%s\nsample_resident=%s\n' "$sha" "$resident"
        cat <<'UNIX'
export LC_ALL=C
tab=$(printf '\t')
port=17832
os=$(uname -s)
listener=$(sudo -n lsof -a -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | head -n 1)
if [ -z "$listener" ] && [ "$os" = Linux ]; then
    listener=$(sudo -n ss -lntpH "sport = :$port" 2>/dev/null |
        sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' | head -n 1)
fi
pid=${listener:-0}
started=$(ps -p "$pid" -o lstart= 2>/dev/null)
hash=
if [ "$pid" -gt 0 ]; then
    if [ "$os" = Linux ]; then
        hash=$(sudo -n sha256sum "/proc/$pid/exe" 2>/dev/null)
    else
        path=$(ps -p "$pid" -o comm=)
        if [ -n "$path" ]; then hash=$(sudo -n shasum -a 256 "$path" 2>/dev/null); fi
    fi
fi
printf 'identity\t%s\t%s\n' "$pid" "${hash%% *}"
fixture=$(mktemp -d) || exit
trap 'rm -rf "$fixture" "$work"; cdl_site_close' EXIT
dd if=/dev/zero of="$fixture/sample.bin" bs=1048576 count=1 2>/dev/null || exit
printf 'conductor' | dd of="$fixture/sample.bin" bs=1 seek=4096 conv=notrunc 2>/dev/null || exit
dd if="$fixture/sample.bin" of="$fixture/part.bin" bs=4096 skip=1 count=1 2>/dev/null || exit
printf '%s' '{"Filters":[{"PackageMatchField":"PackageIdentifier","RequestMatch":{"KeyWord":"HoKim.DataPond","MatchType":"Exact"}}]}' > "$fixture/search.json"
snapshot() {
    if [ "$os" = Linux ]; then
        awk -v tick="$1" -v hz="$hz" -v page="$page_kib" '{
            sub(/^.*\) /, "")
            if (NF >= 22) printf "resident\t%d\t%.6f\t%d\n",tick,($12+$13)/hz,$22*page
        }' "/proc/$pid/stat" 2>/dev/null
        return
    fi
    ps -p "$pid" -o time= -o rss= | awk -v tick="$1" 'NF==2 {
        n=split($1, t, /[:-]/)
        seconds=t[n]+60*t[n-1]+3600*t[n-2]+86400*t[n-3]
        printf "resident\t%d\t%.6f\t%d\n",tick,seconds,$2
    }'
}
while IFS="$tab" read -r id mode url; do
    i=0
    while [ "$i" -lt 5 ]; do
        i=$((i + 1))
        set -- "$url"
        deadline=12
        body=/dev/null
        expected_body=
        case "$mode" in
            options) set -- -X OPTIONS -H "Origin: $console" -H 'Access-Control-Request-Method: POST' -H 'Access-Control-Request-Headers: content-type' "$@" ;;
            home) set -- --get --data-urlencode "path=$HOME" "$@" ;;
            download) deadline=45; set -- --location "$@" ;;
            blob) deadline=45 ;;
            file) body="$fixture/reply"; expected_body="$fixture/sample.bin"
                set -- --get --data-urlencode "path=$fixture/sample.bin" "$@" ;;
            part) body="$fixture/reply"; expected_body="$fixture/part.bin"
                set -- --get --data-urlencode "path=$fixture/sample.bin" --data-urlencode offset=4096 --data-urlencode length=4096 "$@" ;;
            export) body="$fixture/reply"; expected_body="$fixture/sample.bin"
                set -- --get --data-urlencode "path=$fixture/" "$@" ;;
            winget_search) body="$fixture/reply"
                set -- -H 'Content-Type: application/json' --data-binary "@$fixture/search.json" "$@" ;;
            winget_manifest) body="$fixture/reply" ;;
        esac
        status=0
        values=$(curl --silent --show-error --connect-timeout 6 --max-time "$deadline" --output "$body" \
            --write-out '%{http_code}\t%{time_total}\t%{time_starttransfer}\t%{time_appconnect}\t%{speed_download}' "$@") || status=$?
        if [ "$status" -eq 0 ] && [ -n "$expected_body" ] && ! cmp -s "$expected_body" "$body"; then
            status=body_mismatch
        fi
        case "$mode:${values%%"$tab"*}" in
            winget_*:200)
                if ! grep -Eq '"PackageIdentifier"[[:space:]]*:[[:space:]]*"HoKim[.]DataPond"' "$body"; then
                    status=body_mismatch
                fi ;;
        esac
        printf 'http\t%s\t%s\t%s\n' "$id" "$status" "$values"
    done
done <<'HTTP'
UNIX
        cat "$work/http"
        printf 'HTTP\n'
        cat <<'RESIDENT'
if [ "$sample_resident" -eq 1 ] && [ "${hash%% *}" = "$expected" ] && [ "$started" = "$(ps -p "$pid" -o lstart=)" ]; then
    if [ "$os" = Linux ]; then
        hz=$(getconf CLK_TCK)
        page_kib=$(($(getconf PAGESIZE) / 1024))
    fi
    printf 'process_start\t%s\n' "$(ps -p "$pid" -o lstart=)"
    (
        start=$(date +%s)
        tick=0
        while [ "$tick" -le 60 ]; do
            snapshot "$tick"
            tick=$((tick + 1))
            delay=$((start + tick - $(date +%s)))
            if [ "$tick" -le 60 ] && [ "$delay" -gt 0 ]; then sleep "$delay"; fi
        done
        after=$(ps -p "$pid" -o lstart=)
        printf 'process_end\t%s\n' "$after"
    )
fi
RESIDENT
    } | guest 'sh -s'
}

windows_body() {
    printf "\$expected = '%s'\n\$sampleResident = %s\n\$consoleOrigin = '%s'\n" "$sha" "$resident" "$console"
    cat <<'WINDOWS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($physical) {
    Add-Type -AssemblyName System.Windows.Forms
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $active = & query.exe session | Where-Object { $_ -match ('^\s*>?console\s+\S+\s+' + $session + '\s+Active') }
    $screen = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    if (!$active -or "$($screen.Width)x$($screen.Height)" -ne '1920x1080') {
        throw "Expected the active 1920x1080 physical console, got session $session ($screen)"
    }
    "console`t$session`t1920x1080"
}
$owner = & netstat.exe -ano -p tcp | ForEach-Object {
    if ($_ -match '^\s*TCP\s+127\.0\.0\.1:17832\s+0\.0\.0\.0:0\s+\S+\s+(\d+)\s*$') {
        [int]$Matches[1]
    }
} | Select-Object -First 1
$process = if ($owner) { Get-Process -Id $owner -ErrorAction SilentlyContinue }
$hash = if ($process -and $process.Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $process.Path).Hash.ToLowerInvariant() }
"identity`t$($process.Id)`t$hash"
$base = if ($physical) { $root } else { $env:TEMP }
$fixture = Join-Path $base ([guid]::NewGuid().ToString('n'))
$sample = Join-Path $fixture 'sample.bin'
$part = Join-Path $fixture 'part.bin'
$reply = Join-Path $fixture 'reply.bin'
$search = Join-Path $fixture 'search.json'
[IO.Directory]::CreateDirectory($fixture) | Out-Null
$sampleBytes = New-Object byte[] 1048576
$partBytes = New-Object byte[] 4096
[Text.Encoding]::ASCII.GetBytes('conductor').CopyTo($partBytes, 0)
$partBytes.CopyTo($sampleBytes, 4096)
[IO.File]::WriteAllBytes($sample, $sampleBytes)
[IO.File]::WriteAllBytes($part, $partBytes)
$sampleHash = (Get-FileHash -LiteralPath $sample).Hash
$partHash = (Get-FileHash -LiteralPath $part).Hash
try {
[IO.File]::WriteAllText($search, '{"Filters":[{"PackageMatchField":"PackageIdentifier","RequestMatch":{"KeyWord":"HoKim.DataPond","MatchType":"Exact"}}]}')
$requests = @'
WINDOWS
    cat "$work/http"
    cat <<'WINDOWS'
'@
foreach ($line in ($requests -split '\r?\n' | Where-Object { $_ })) {
    $id, $mode, $url = $line -split "`t"
    $arguments = @($url)
    $deadline = 12
    $body = 'NUL'
    $expectedBody = ''
    switch ($mode) {
        'options' { $arguments += @('-X', 'OPTIONS', '-H', "Origin: $consoleOrigin", '-H', 'Access-Control-Request-Method: POST', '-H', 'Access-Control-Request-Headers: content-type') }
        'home' { $arguments += @('--get', '--data-urlencode', "path=$env:USERPROFILE") }
        'download' { $deadline = 45; $arguments += '--location' }
        'blob' { $deadline = 45 }
        'file' { $body = $reply; $expectedBody = $sampleHash; $arguments += @('--get', '--data-urlencode', "path=$sample") }
        'part' { $body = $reply; $expectedBody = $partHash; $arguments += @('--get', '--data-urlencode', "path=$sample", '--data-urlencode', 'offset=4096', '--data-urlencode', 'length=4096') }
        'export' { $body = $reply; $expectedBody = $sampleHash; $arguments += @('--get', '--data-urlencode', "path=$fixture/") }
        'winget_search' { $body = $reply; $arguments += @('-H', 'Content-Type: application/json', '--data-binary', "@$search") }
        'winget_manifest' { $body = $reply }
    }
    foreach ($run in 1..5) {
        $values = & curl.exe --silent --connect-timeout 6 --max-time $deadline --output $body --write-out '%{http_code}\t%{time_total}\t%{time_starttransfer}\t%{time_appconnect}\t%{speed_download}' @arguments
        $status = $LASTEXITCODE
        if ($status -eq 0 -and $expectedBody -and (Get-FileHash -LiteralPath $reply).Hash -ne $expectedBody) {
            $status = 'body_mismatch'
        }
        if ($status -eq 0 -and $mode -like 'winget_*' -and $values -like "200`t*") {
            if ((Get-Content -LiteralPath $reply -Raw) -notmatch '"PackageIdentifier"\s*:\s*"HoKim[.]DataPond"') {
                $status = 'body_mismatch'
            }
        }
        "http`t$id`t$status`t$values"
    }
}
} finally {
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
if ($sampleResident -and $process -and $hash -eq $expected) {
    $started = [Diagnostics.Stopwatch]::StartNew()
    "process_start`t$($process.StartTime.Ticks)"
    for ($tick = 0; $tick -le 60; $tick++) {
        $process.Refresh()
        if ($process.HasExited) { return }
        [string]::Format([cultureinfo]::InvariantCulture, "resident`t{0}`t{1:F6}`t{2}", $tick, $process.CPU, [math]::Floor($process.WorkingSet64 / 1KB))
        $delay = 1000 * ($tick + 1) - $started.ElapsedMilliseconds
        if ($delay -gt 0 -and $tick -lt 60) { Start-Sleep -Milliseconds $delay }
    }
    "process_end`t$($process.StartTime.Ticks)"
}
WINDOWS
}

physical_probe() {
    task=ConductorOptimize$$
    prefix="\$ErrorActionPreference='Stop'; \$ProgressPreference='SilentlyContinue'; \$root=Join-Path \$env:USERPROFILE 'Desktop\Agents\conductor-optimize-$$';"
    action=$(printf '%s\n' "$prefix & ([ScriptBlock]::Create([IO.File]::ReadAllText((Join-Path \$root 'runner.ps1'))))" | encode)
    cleanup() {
        cleanup_cmd=$(printf '%s\n' "$prefix Stop-ScheduledTask -TaskName '$task' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName '$task' -Confirm:\$false -ErrorAction SilentlyContinue; if (Test-Path \$root) { Remove-Item -LiteralPath \$root -Recurse -Force }; if ((Test-Path \$root) -or (Get-ScheduledTask -TaskName '$task' -ErrorAction SilentlyContinue)) { exit 1 }" | encode)
        if ! guest "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $cleanup_cmd"; then
            printf 'Physical cleanup failed for %s\n' "$task" >&2
            return 1
        fi
    }
    trap 'status=$?; cleanup || status=1; rm -rf -- "$work"; cdl_site_close; exit "$status"' EXIT
    setup=$(printf '%s\n' "$prefix New-Item -ItemType Directory \$root | Out-Null; foreach (\$name in @('probe.ps1','runner.ps1')) { [IO.File]::WriteAllBytes((Join-Path \$root \$name), [Convert]::FromBase64String([Console]::ReadLine())) }; \$a=New-ScheduledTaskAction -Execute 'powershell.exe' -WorkingDirectory \$root -Argument '-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $action'; \$p=New-ScheduledTaskPrincipal -UserId \$env:USERNAME -LogonType Interactive; Register-ScheduledTask -TaskName '$task' -Action \$a -Principal \$p | Out-Null; Start-ScheduledTask -TaskName '$task'" | encode)
    {
        { printf '\357\273\277$physical = $true\n'; windows_body; } | base64 | tr -d '\n'
        printf '\n'
        {
            printf '\357\273\277%s\n' "$prefix"
            cat <<'WINDOWS'
try {
    & ([ScriptBlock]::Create([IO.File]::ReadAllText((Join-Path $root 'probe.ps1')))) |
        Out-File (Join-Path $root 'samples.txt') -Encoding ascii
} catch {
    $_ | Out-String | Out-File (Join-Path $root 'error.txt') -Encoding ascii
} finally {
    New-Item -ItemType File (Join-Path $root 'done') | Out-Null
}
WINDOWS
        } | base64 | tr -d '\n'
        printf '\n'
    } | guest "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $setup"
    read_cmd=$(printf '%s\n' "$prefix if (Test-Path (Join-Path \$root 'done')) { if (Test-Path (Join-Path \$root 'error.txt')) { Get-Content (Join-Path \$root 'error.txt'); exit 1 }; Get-Content (Join-Path \$root 'samples.txt') }" | encode)
    attempt=0
    while [ "$attempt" -lt 150 ]; do
        if ! guest "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $read_cmd" > "$work/physical"; then
            cat "$work/physical" >&2
            return 1
        fi
        if [ -s "$work/physical" ]; then
            cat "$work/physical"
            return
        fi
        attempt=$((attempt + 1))
        sleep 4
    done
    printf 'Timed out waiting for physical console task %s\n' "$task" >&2
    return 1
}

status=0
case "$kind:$platform" in
    vm:windows)
        bootstrap=$(printf "%s\n" '$script = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::ReadLine())); & ([ScriptBlock]::Create($script))' | encode)
        command="powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $bootstrap"
        { windows_body | base64 | tr -d '\n'; printf '\n'; } |
            guest "$command" > "$work/raw" || status=$? ;;
    physical:*) physical_probe > "$work/raw" || status=$? ;;
    *) unix_probe > "$work/raw" || status=$? ;;
esac

tr -d '\r' < "$work/raw" > "$work/samples"
if [ -n "${STAGE_SAMPLES-}" ]; then
    awk -F '\t' -v OFS='\t' -v device="$device" -v sha="$sha" '
        NF == 5 && $1 == device && $2 == sha && $5 ~ /^[0-9]+$/ {
            print "stage",$3,$4,$5
        }
    ' "$STAGE_SAMPLES" >> "$work/samples"
fi
if [ -n "${RAW_OUT-}" ]; then cp "$work/samples" "$RAW_OUT"; fi
awk -f "$here/optimize-results.awk" -v device="$device" -v version="$version" -v sha="$sha" \
    -v transport="$status" "$work/samples" "$table"
exit "$status"
