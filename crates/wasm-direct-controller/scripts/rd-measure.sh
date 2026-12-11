#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
fleet=crates/wasm-direct-controller/scripts
seed=$root/$fleet/fleet-driver
revision=$(git rev-parse --verify "${VPN_RD_REVISION:-HEAD}^{commit}")
source_base=${VPN_FLEET_SOURCE_BASE:-699469acdaa}
# The seed, the MEMORY origin, the builder paths and the devices come from
# MEMORY (site.sh); a host the site reserves (CDL_RESERVED_HOSTS, a glob)
# never takes a measurement.
. "$root/hack/controller/measure/site.sh"
remote_seed=${VPN_FLEET_REMOTE_SEED:-${CDL_REMOTE_SEED:?}}
memory=${VPN_MEMORY_ORIGIN:-$CDL_MEMORY_ORIGIN}
release=${VPN_RD_RELEASE:-643}
case "$release" in 643|644|646|647) ;; *) exit 2 ;; esac
physical=$(cdl_fleet_where kind physical)
first_linux=$(comm -12 <(cdl_fleet_where platform linux | sort) <(cdl_fleet_where kind vm | sort) | head -n 1)
linux=${1:-$first_linux}
[[ $# -le 1 && $linux =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ && ${linux,,} != ${CDL_RESERVED_HOSTS:?} && $linux != "$physical" ]]
export VPN_RD_LINUX_SSH=
if [[ -z $(cdl_fleet alias "$linux") ]]; then export VPN_RD_LINUX_SSH=$linux; fi
export VPN_RD_RELEASE=$release
destination=memory/live/conductor/files/20261207-conductor-vpn-paths/rd-measure-$release.tsv
exec 9>"$(git rev-parse --git-common-dir)/vpn-fleet.lock"
flock -n 9
scratch=$(mktemp -d "$root/.rd-measure.XXXXXX")
out=$scratch/driver
mkdir "$out"
output=$scratch/rd-measure.tsv
devices=("$linux" "$physical")
remote_work=
prepared=0
switched=0
windows_tunnel=
linux_pattern=0
windows_pattern=0
step=prepare
printf 'commit\tsource\ttarget\tfps\tavg_fps\tframes\tfps_1pct_low\tx_expected\ty_expected\tx_observed\ty_observed\terror_px\tstatus\n' >"$output"

for script in guest-functions stage-matched switch-fleet switch-linux check-windows-package windows-535 cleanup-fleet; do
  sed "s/633/$release/g" "$seed/$script" >"$out/$script"
done
# Only these two endpoints receive the locally transferred trial packages.
# The driver copies read a fleet of these two devices alone.
{
  grep '^#' "$CDL_FLEET"
  awk -F '\t' -v p="$physical" '$1 == p' "$CDL_FLEET"
  if [[ -n $VPN_RD_LINUX_SSH ]]; then
    printf '%s\t%s\tlinux\t%s\tssh\t-\t-\t-\t-\n' "$linux" "$linux" "$(ssh -o BatchMode=yes "$linux" uname -m)"
  else
    awk -F '\t' -v l="$linux" '$1 == l' "$CDL_FLEET"
  fi
} >"$out/fleet.tsv"
export CDL_FLEET=$out/fleet.tsv
sed -i '/^if \[\[ \$platform != windows \]\]; then/,/^else$/s@curl -fSs .* -o \([^;]*\); @test -s \1; @' "$out/stage-matched"
sed -i '/^& curl.exe /d;s/\$LASTEXITCODE -or (Get-FileHash/(Get-FileHash/' "$out/stage-matched"
sed -i 's/--relay --share/--relay --no-update --share/' "$out/switch-linux"
cp "$seed/public-621.json" "$out/"
source "$out/guest-functions"

linux_command() {
  guest "$linux" "${1//conductor-643-gate/conductor-$release-gate}"
}

windows_command() {
  local command=${1//conductor-643-gate/conductor-$release-gate}
  ps_guest $physical "${command//Conductor643/Conductor$release}"
}

stop_pattern() {
  if [[ $1 == "$linux" ]]; then
    if (( linux_pattern )); then
      linux_command 'set -eu; d=/tmp/conductor-643-gate; if test -f "$d/pattern.pid"; then kill "$(cat "$d/pattern.pid")" 2>/dev/null || :; fi; rm -f "$d/pattern" "$d/pattern.pid" "$d/pattern.log"' || return
      linux_pattern=0
    fi
  elif (( windows_pattern )); then
    windows_command '
$ErrorActionPreference="Stop"
$name="Conductor643Pattern"
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
  if ((Get-ScheduledTask -TaskName $name).State -eq "Running") {
    Stop-ScheduledTask -TaskName $name
  }
  Unregister-ScheduledTask -TaskName $name -Confirm:$false
}
' || return
    windows_pattern=0
  fi
}

start_pattern() {
  if [[ $1 == "$linux" ]]; then
    linux_pattern=1
    guest_ssh "$linux" "set -eu; umask 077; cat > /tmp/conductor-$release-gate/pattern; chmod 700 /tmp/conductor-$release-gate/pattern" <"$scratch/rd-pattern" || return
    linux_command 'set -eu; d=/tmp/conductor-643-gate; DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority nohup "$d/pattern" </dev/null >"$d/pattern.log" 2>&1 & p=$!; echo "$p" >"$d/pattern.pid"; sleep 1; kill -0 "$p" || { cat "$d/pattern.log"; exit 1; }'
  elif [[ ${2:-} == input ]]; then
    windows_command '
$ErrorActionPreference="Stop"
$ProgressPreference="SilentlyContinue"
$name="Conductor643Pattern"
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw "Existing pattern task" }
$directory=Join-Path $env:USERPROFILE "Desktop\Agents\conductor-643-gate"
$path=Join-Path $directory "input-pattern.exe"
$action=New-ScheduledTaskAction -Execute $path -WorkingDirectory $directory
$principal=New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 3)
Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings | Out-Null
' || return
    windows_pattern=1
    windows_command '
$ErrorActionPreference="Stop"
$ProgressPreference="SilentlyContinue"
Start-ScheduledTask -TaskName Conductor643Pattern
Start-Sleep -Seconds 2
if ((Get-ScheduledTask -TaskName Conductor643Pattern).State -ne "Running") { throw "Interactive input pattern exited" }
'
  else
    windows_command '
$ErrorActionPreference="Stop"
$name="Conductor643Pattern"
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw "Existing pattern task" }
$directory=Join-Path $env:USERPROFILE "Desktop\Agents\conductor-643-gate"
$path=Join-Path $directory "pattern.ps1"
Remove-Item -LiteralPath (Join-Path $directory "pattern.ready"),(Join-Path $directory "pattern.error") -ErrorAction SilentlyContinue
$script=@"
`$ErrorActionPreference = "Stop"
try {
Add-Type -AssemblyName PresentationFramework
`$window = New-Object Windows.Window
`$window.WindowStyle = "None"
`$window.ResizeMode = "NoResize"
`$window.WindowState = "Maximized"
`$window.Topmost = `$true
`$brush = New-Object Windows.Media.LinearGradientBrush
foreach (`$pair in @(@("Black",0),@("Orange",0.5),@("Blue",1))) {
  `$stop = New-Object Windows.Media.GradientStop
  `$stop.Color = [System.Windows.Media.ColorConverter]::ConvertFromString([string]`$pair[0])
  `$stop.Offset = `$pair[1]
  `$brush.GradientStops.Add(`$stop)
}
`$rotation = [System.Windows.Media.RotateTransform]::new(0,0.5,0.5)
`$brush.RelativeTransform = `$rotation
`$panel = New-Object Windows.Controls.Border
`$panel.Background = `$brush
`$window.Content = `$panel
`$motion = New-Object Windows.Media.Animation.DoubleAnimation
`$motion.From = 0
`$motion.To = 360
`$motion.Duration = [Windows.Duration]::new([TimeSpan]::FromSeconds(1))
`$motion.RepeatBehavior = [Windows.Media.Animation.RepeatBehavior]::Forever
`$window.Add_ContentRendered({
  `$rotation.BeginAnimation([Windows.Media.RotateTransform]::AngleProperty,`$motion)
  [IO.File]::WriteAllText((Join-Path `$PSScriptRoot "pattern.ready"),"ready")
})
[void]`$window.ShowDialog()
} catch {
  [IO.File]::WriteAllText((Join-Path `$PSScriptRoot "pattern.error"),(`$_ | Out-String))
  exit 1
}
"@
Set-Content -LiteralPath $path -Value $script -Encoding UTF8
$arguments="-NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File "+[char]34+$path+[char]34
$action=New-ScheduledTaskAction -Execute powershell.exe -Argument $arguments
$principal=New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 6)
Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings | Out-Null
' || return
    windows_pattern=1
    windows_command '
$ErrorActionPreference="Stop"
Start-ScheduledTask -TaskName Conductor643Pattern
$ready=Join-Path $env:USERPROFILE "Desktop\Agents\conductor-643-gate\pattern.ready"
$failure=Join-Path (Split-Path -Parent $ready) "pattern.error"
for ($i=0; $i -lt 20; $i++) {
  Start-Sleep -Milliseconds 250
  if (Test-Path -LiteralPath $failure) { throw (Get-Content -LiteralPath $failure -Raw) }
  if ((Get-ScheduledTask -TaskName Conductor643Pattern).State -eq "Running" -and
      (Test-Path -LiteralPath $ready)) { exit 0 }
}
throw "Interactive Windows pattern failed to start"
'
  fi
}

cleanup() {
  local result=$?
  trap - EXIT
  cdl_site_close
  if (( result == 0 )) && [[ $step != complete ]]; then result=1; fi
  if (( result )); then
    printf '%s\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\tfailed:%s:%s\n' "$revision" "$step" "$result" >>"$output"
    for log in "$scratch"/{build,package,pattern-build}.log "$out"/*.log; do
      [[ ! -s $log ]] || tail -n 12 "$log" >&2
    done
  fi
  if [[ -n $windows_tunnel ]]; then
    kill "$windows_tunnel" 2>/dev/null || :
    wait "$windows_tunnel" 2>/dev/null || :
  fi
  stop_pattern "$linux" || result=1
  stop_pattern $physical || result=1
  if (( switched )); then
    if bash "$out/switch-fleet" 621 rollback && bash "$out/switch-fleet" 621 baseline; then
      printf '%s\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t621-verified\n' "$revision" >>"$output"
    else
      result=1
      printf '%s\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t621-verification-failed\n' "$revision" >>"$output"
      for log in "$out"/switch-621-*.log; do [[ ! -f $log ]] || tail -n 12 "$log" >&2; done
    fi
  fi
  if (( prepared )); then bash "$out/cleanup-fleet" || result=1; fi
  if [[ -n $remote_work ]]; then
    ssh -o BatchMode=yes "$builder" "rm -rf -- '$remote_work'" || result=1
  fi
  if curl -fsS --max-time 30 -X PUT -H 'X-Player: conductor'       -H 'Content-Type: text/plain' --data-binary @"$output" "$memory/api/v2/$destination" >/dev/null &&
    curl -fsS --max-time 30 "$memory/raw/$destination" >"$scratch/readback.tsv" &&
    cmp "$output" "$scratch/readback.tsv"; then
    printf 'MEMORY readback verified (%s)\n' "$(sha256sum <"$output")"
    rm -rf -- "$scratch"
  else
    printf 'Evidence archive failed: %s\n' "$output" >&2
    result=1
  fi
  printf '%s exit=%s\n' "$(TZ=Asia/Seoul date '+%F %T KST')" "$result"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s build %s as %s\n' "$(TZ=Asia/Seoul date '+%F %T KST')" "$revision" "$release"
step=preflight-linux
if [[ -n $VPN_RD_LINUX_SSH ]]; then
  guest "$linux" 'set -eu; test "$(uname -m)" = x86_64; test "$(systemd-detect-virt)" = none'
fi
linux_command 'test ! -e /tmp/conductor-643-gate && command -v socat && DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority xdotool getmouselocation --shell >/dev/null'
step=compile-probe
rustc --edition 2024 -C panic=abort -O "$seed/rd-probe.rs" -o "$scratch/rd-probe"
rustc --edition 2024 -C panic=abort -O "$seed/rd-pattern.rs" -o "$scratch/rd-pattern"
step=build
build_status=0
bash "$fleet/build-vpn-fleet.sh" "$source_base" "$revision" "$remote_seed" measure >"$scratch/build.log" 2>&1 || build_status=$?
build_dir=$(head -n 1 "$scratch/build.log")
[[ $build_dir =~ ^$CDL_BUILD_ROOT/conductor/vpn-fleet\.[[:alnum:]]+$ ]]
remote_work=$build_dir
(( build_status == 0 ))
tail -n 8 "$scratch/build.log"

step=build-windows-input-pattern
ssh -nT -o BatchMode=yes "$builder" "mkdir '$remote_work/input-pattern'"
scp -q -o BatchMode=yes "$seed/rd-pattern-windows.rs" "$builder:$remote_work/input-pattern/pattern.rs"
ssh -nT -o BatchMode=yes "$builder" "set -eu
cd '$remote_work/input-pattern'
export PATH=/home/h/.cargo/bin:/usr/bin:/bin
sdk=$CDL_BUILD_ROOT/windows-sdk/sdk/Lib/10.0.26100.0
export RUSTFLAGS=\"-C linker=/usr/bin/lld-link-21 -L native=\$sdk/um/x64 -C link-arg=/ENTRY:mainCRTStartup -C link-arg=/SUBSYSTEM:WINDOWS\"
printf '%s\\n' '[package]' 'name = \"rd-pattern-windows\"' 'version = \"0.1.0\"' 'edition = \"2024\"' '[[bin]]' 'name = \"rd-pattern-windows\"' 'path = \"pattern.rs\"' '[profile.release]' 'panic = \"abort\"' > Cargo.toml
cargo rustc --offline --release --target x86_64-pc-windows-msvc -Zbuild-std=core,panic_abort -- -C link-arg=/NODEFAULTLIB:msvcrt" >"$scratch/pattern-build.log" 2>&1
scp -q -o BatchMode=yes "$builder:$remote_work/input-pattern/target/x86_64-pc-windows-msvc/release/rd-pattern-windows.exe" "$scratch/input-pattern.exe"

step=package
sed "s/2026\.11\.633\.0/2026.11.$release.0/g" "$seed/package-windows" >"$scratch/package-windows"
scp -q -o BatchMode=yes "$scratch/package-windows" "$builder:$remote_work/"
ssh -n -o BatchMode=yes "$builder" "sh '$remote_work/package-windows' '$remote_work' x86_64" >"$scratch/package.log" 2>&1
step=artifact-transfer
msix_file=wasm-direct-installer-windows-11-x86_64.msix
windows_package=$remote_work/packages/windows-x86_64/downloads/$msix_file
ssh -n -o BatchMode=yes "$builder" "sha256sum '$remote_work/binaries/x86_64-unknown-linux-gnu' '$remote_work/binaries/x86_64-pc-windows-msvc.exe' '$windows_package'" |
  awk -v msix="$msix_file" '
    NR == 1 { print "linux\tx86_64\tbinary\t" $1 "\tlocal" }
    NR == 2 { print "windows\tx86_64\tbinary\t" $1 "\tlocal" }
    NR == 3 { print "windows\tx86_64\tmsix\t" $1 "\t" msix }
  ' >"$out/artifact-plan.tsv"
[[ $(wc -l <"$out/artifact-plan.tsv") == 3 ]]
linux_sha=$(awk -F '\t' '$1 == "linux" {print $4}' "$out/artifact-plan.tsv")
msix_sha=$(awk -F '\t' '$1 == "windows" && $3 == "msix" {print $4}' "$out/artifact-plan.tsv")
[[ $linux_sha =~ ^[a-f0-9]{64}$ && $msix_sha =~ ^[a-f0-9]{64}$ ]]
ssh -n -o BatchMode=yes "$builder" "cat '$windows_package'" >"$scratch/trial.msix"
[[ $(sha256sum <"$scratch/trial.msix") == "$msix_sha  -" ]]

step=baseline
# Verify the live 621 digests without changing either endpoint.
linux_621=$(jq -er '.[]|select(.platform=="linux" and .arch=="x86_64" and .kind=="wasm-direct-controller")|.sha256' "$out/public-621.json")
[[ $linux_621 =~ ^[a-f0-9]{64}$ ]]
guest "$linux" "p=\$(systemctl show -p MainPID --value wasm-direct-controller); test \$p -gt 0 && printf '%s  /proc/%s/exe\\n' '$linux_621' \$p | sudo -n sha256sum -c --status -"
bash "$out/check-windows-package" $physical 621
linux_command 'test ! -e /tmp/conductor-643-gate && command -v socat && DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority xdotool getmouselocation --shell >/dev/null'
windows_command '
$ErrorActionPreference="Stop"
$dir=Join-Path $env:USERPROFILE "Desktop\Agents\conductor-643-gate"
if (Test-Path $dir) { throw "Existing 643 trial workspace" }
if (Get-ScheduledTask -TaskName Conductor643Switch -ErrorAction SilentlyContinue) { throw "Existing 643 switch task" }
'

step=stage
prepared=1
stage_command="umask 077 && mkdir /tmp/conductor-$release-gate && cat > /tmp/conductor-$release-gate/candidate.next"
if [[ -n $VPN_RD_LINUX_SSH ]]; then
  ssh -nT -o BatchMode=yes "$builder" "cat '$remote_work/binaries/x86_64-unknown-linux-gnu'" |
    guest_ssh "$linux" "$stage_command"
else
  printf -v stage_command '%q' "$stage_command"
  ssh -o BatchMode=yes "$builder" "sh '$vm' ubuntu $stage_command < '$remote_work/binaries/x86_64-unknown-linux-gnu'"
fi
windows_command '
$ErrorActionPreference="Stop"
New-Item -ItemType Directory -Path (Join-Path $env:USERPROFILE "Desktop\Agents\conductor-643-gate") | Out-Null'
scp -q -o BatchMode=yes "$scratch/trial.msix" "$physical:$CDL_AGENTS_DIR/conductor-$release-gate/trial.msix"
scp -q -o BatchMode=yes "$scratch/input-pattern.exe" "$physical:$CDL_AGENTS_DIR/conductor-$release-gate/input-pattern.exe"
for device in "${devices[@]}"; do
  bash "$out/stage-matched" "$device" >"$out/stage-$device.log" 2>&1
done

step=switch
# Override Windows update activation for the trial process only.
windows_command '
$ErrorActionPreference="Stop"
$path=Join-Path $env:USERPROFILE "Desktop\Agents\conductor-643-gate\switch.ps1"
$script=Get-Content -LiteralPath $path -Raw
$anchor=[regex]::Escape(("{0}env:WASM_DIRECT_CONTROLLER_UPDATE=" -f [char]36))
$settings=[regex]::Matches($script,"(?m)^[ \t]*"+$anchor+"[^\r\n]+")
if ($settings.Count -ne 1) { throw "Could not locate the trial update setting" }
$line=$settings[0].Value
$override="    {0}argsText += {1} --no-update{1}" -f [char]36,[char]34
$script=$script.Replace($line, $line+[Environment]::NewLine+$override)
Set-Content -LiteralPath $path -Value $script -Encoding UTF8
'
switched=1
bash "$out/switch-fleet" "$release" measure
step=verify-windows-trial
# The interactive switch task can inspect the elevated controller image.
# Match its verified image digest to the manifest and its PID to the live listener.
windows_sha=$(awk -F '\t' '$1 == "windows" && $3 == "binary" {print $4}' "$out/artifact-plan.tsv")
[[ $windows_sha =~ ^[a-f0-9]{64}$ ]]
verified=$(tr -d '\r' <"$out/switch-$release-measure-$physical.log" |
  sed -nE "s/^verified version=2026\.11\.$release\.0 pid=([0-9]+) digest=$windows_sha id=([0-9a-f-]+) .*$/\1\t\2/Ip")
IFS=$'\t' read -r verified_pid verified_id <<<"$verified"
[[ $verified_pid =~ ^[0-9]+$ && $verified_id =~ ^[0-9a-f-]+$ ]]
windows_command '
$ErrorActionPreference="Stop"
$listener=netstat.exe -ano -p TCP | Select-String "127\.0\.0\.1:17832\s+\S+\s+LISTENING\s+(\d+)\s*$" | Select-Object -First 1
if (!$listener -or $listener.Matches[0].Groups[1].Value -ne "'"$verified_pid"'") { throw "Controller listener PID differs from the verified switch PID" }
$info=Invoke-RestMethod -TimeoutSec 4 http://127.0.0.1:17832/v1/info
if ($info.controllerId -ne "'"$verified_id"'") { throw "Controller ID differs from the verified switch ID" }
'

step=connect
# Each request enters the source machine's controller and traverses its peer route.
windows_port=17868
ssh -nNT -o BatchMode=yes -o ExitOnForwardFailure=yes -o ConnectTimeout=10 \
  -L "127.0.0.1:$windows_port:127.0.0.1:17832" $physical &
windows_tunnel=$!
linux_id=$(guest "$linux" 'curl -fsS http://127.0.0.1:17832/v1/info' | jq -er .controllerId)
windows_id=$(windows_command '(Invoke-RestMethod http://127.0.0.1:17832/v1/info).controllerId' | tr -d '\r')
[[ $linux_id =~ ^[0-9a-f-]+$ && $windows_id =~ ^[0-9a-f-]+$ && $linux_id != "$windows_id" ]]
connected=0
for _ in $(seq 1 30); do
  kill -0 "$windows_tunnel"
  if curl -fsS --max-time 6 "http://127.0.0.1:$windows_port/v1/peers/$linux_id/v1/desktop/monitors" >"$scratch/linux-monitor.json" &&
    guest "$linux" "curl -fsS --max-time 6 'http://127.0.0.1:17832/v1/peers/$windows_id/v1/desktop/monitors'" >"$scratch/windows-monitor.json"; then
    connected=1
    break
  fi
  sleep 2
done
(( connected ))
for monitor_file in "$scratch"/{linux,windows}-monitor.json; do
  jq -er '.monitors | (map(select(.primary)) + .)[0] |
    [.id,.x,.y,.width,.height,.captureWidth,.captureHeight,(.maxFps // 0)] | @tsv' "$monitor_file" >"$monitor_file.tsv"
done
[[ $(cut -f8 "$scratch/linux-monitor.json.tsv") == 60 ]]

probe() {
  local source=$1
  shift
  if [[ $source == "$linux" ]]; then
    coproc RD_LINK { guest_ssh "$linux" 'socat STDIO TCP:127.0.0.1:17832'; }
    local link_pid=$RD_LINK_PID
    local probe_result=0
    "$scratch/rd-probe" "$@" 3>&1 <&"${RD_LINK[0]}" >&"${RD_LINK[1]}" || probe_result=$?
    kill "$link_pid" 2>/dev/null || :
    wait "$link_pid" 2>/dev/null || :
    return "$probe_result"
  else
    (
      exec 4<>"/dev/tcp/127.0.0.1/$windows_port"
      "$scratch/rd-probe" "$@" 3>&1 <&4 >&4
    )
  fi
}

windows_cursor() {
  local command
  command=$(cat <<'POWERSHELL'
$ErrorActionPreference="Stop"
$dir=Join-Path $env:USERPROFILE "Desktop\Agents\conductor-643-gate"
$name="Conductor643Cursor"
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw "Existing cursor task" }
$path=Join-Path $dir "cursor.txt"
Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue
$code=@'
Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public static class ConductorCursor {
  [StructLayout(LayoutKind.Sequential)] public struct Point { public int X, Y; }
  [DllImport("user32.dll")] public static extern bool GetCursorPos(out Point p);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
"@
[ConductorCursor]::SetProcessDPIAware() | Out-Null
$point=New-Object ConductorCursor+Point
if (![ConductorCursor]::GetCursorPos([ref]$point)) { exit 1 }
[IO.File]::WriteAllText((Join-Path $PSScriptRoot "cursor.txt"), "$($point.X)`t$($point.Y)")
'@
$script=Join-Path $dir "cursor.ps1"
Set-Content -LiteralPath $script -Value $code
$action=New-ScheduledTaskAction -Execute powershell.exe -Argument ("-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "+[char]34+$script+[char]34)
$principal=New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
Register-ScheduledTask -TaskName $name -Action $action -Principal $principal | Out-Null
try {
  Start-ScheduledTask -TaskName $name
  for ($i=0; $i -lt 30 -and !(Test-Path $path); $i++) { Start-Sleep -Milliseconds 200 }
  Get-Content -LiteralPath $path
} finally { Unregister-ScheduledTask -TaskName $name -Confirm:$false }
POWERSHELL
)
  windows_command "$command" | tr -d '\r'
}

gate_failed=0
measure_input() {
  local source=$1 target=$2 path=$3 decoder pid stats count median
  local option=--input-trace tag counter sent observed
  if [[ $target == $physical ]]; then option=--pointer-trace; fi
  local video_in=$scratch/$source-$target.h264 pixels_out=$scratch/$source-$target.gray
  if decoder=$(command -v ffmpeg); then
    mkfifo "$video_in" "$pixels_out"
    "$decoder" -nostdin -hide_banner -loglevel error -fflags nobuffer \
      -probesize 32 -analyzeduration 0 -f h264 -flags low_delay -threads 1 \
      -i pipe:0 -vf 'crop=608:2:1192:56,format=gray' -an -threads 1 \
      -c:v rawvideo -flush_packets 1 -f rawvideo pipe:1 \
      <"$video_in" >"$pixels_out" 2>"$scratch/$source-$target-decoder.log" &
    pid=$!
    stats=$(probe "$source" "$path?fps=60" "$option" 5>"$video_in" 6<"$pixels_out") || stats=
    kill -KILL "$pid" 2>/dev/null || :
    wait "$pid" 2>/dev/null || :
  else
    stats=
  fi
  IFS=$'\t' read -r count median <<<"${stats##*$'\n'}"
  if [[ $count == 20 && $median =~ ^[0-9]+\.[0-9]+$ ]]; then
    printf '%s\t%s\t%s\t60\t-\t%s\t-\t-\t-\t-\t-\t%s\tinput-p50-ms\n' \
      "$revision" "$source" "$target" "$count" "$median" >>"$output"
    while IFS=$'\t' read -r tag counter sent observed; do
      [[ $tag == input ]] || continue
      printf '%s\t%s\t%s\t60\t-\t-\t-\t%s\t%s\t%s\t-\t-\tinput:viewer-monotonic-ns\n' \
        "$revision" "$source" "$target" "$counter" "$sent" "$observed" >>"$output"
    done <<<"$stats"
    awk -v value="$median" 'BEGIN {exit !(value < 50)}' || gate_failed=1
  else
    printf '%s\t%s\t%s\t60\t-\t-\t-\t-\t-\t-\t-\t-\tinput-unavailable\n' \
      "$revision" "$source" "$target" >>"$output"
    gate_failed=1
  fi
}

measure() {
  local source=$1 target=$2 id=$3 config=$4
  local monitor ox oy width height capture_w capture_h max_fps fps effective stats frames low average status point px py x y expected_x expected_y actual_x actual_y cursor error
  IFS=$'\t' read -r monitor ox oy width height capture_w capture_h max_fps <"$config"
  [[ $monitor =~ ^[0-9]+$ && $ox =~ ^-?[0-9]+$ && $oy =~ ^-?[0-9]+$ ]]
  [[ $width =~ ^[0-9]+$ && $height =~ ^[0-9]+$ && $capture_w =~ ^[0-9]+$ && $capture_h =~ ^[0-9]+$ && $max_fps =~ ^[0-9]+$ ]]
  (( width > 0 && height > 0 && capture_w > 0 && capture_h > 0 ))
  local path="/v1/desktop/$id/monitors/$monitor"
  start_pattern "$target"
  for fps in 30 60 120; do
    if ! stats=$(probe "$source" "$path?fps=$fps"); then
      printf '%s\t%s\t%s\t%s\t-\t-\t-\t-\t-\t-\t-\t-\tframe-unavailable\n' \
        "$revision" "$source" "$target" "$fps" >>"$output"
      gate_failed=1
      continue
    fi
    IFS=$'\t' read -r frames low average <<<"${stats##*$'\n'}"
    while IFS=$'\t' read -r tag index gap keyframe skipped; do
      [[ $tag == gap ]] || continue
      printf '%s\t%s\t%s\t%s\t-\t-\t-\t%s\t%s\t%s\t%s\t-\tgap:sequence\n' \
        "$revision" "$source" "$target" "$fps" "$index" "$gap" "$keyframe" "$skipped" >>"$output"
    done <<<"$stats"
    effective=$fps
    if (( max_fps > 0 && max_fps < fps )); then effective=$max_fps; fi
    status=frame-pass
    if ! awk -v avg="$average" -v low="$low" -v effective="$effective" -v requested="$fps" \
      'BEGIN {exit !(avg >= 0.9 * effective && (requested != 60 || low >= 50))}'; then
      status=frame-fail
      gate_failed=1
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t-\t-\t-\t-\t-\t%s:target-%s\n' \
      "$revision" "$source" "$target" "$fps" "$average" "$frames" "$low" "$status" "$effective" >>"$output"
  done
  if [[ $target == $physical ]]; then
    stop_pattern "$target"
    start_pattern "$target" input
  fi
  measure_input "$source" "$target" "$path"
  # Measure pointer placement after closing the animation on either platform.
  stop_pattern "$target"
  for point in '25 25' '75 25' '50 50' '25 75' '75 75'; do
    read -r px py <<<"$point"
    x=$((capture_w * px / 100))
    y=$((capture_h * py / 100))
    expected_x=$((ox + x * width / capture_w))
    expected_y=$((oy + y * height / capture_h))
    if ! probe "$source" "$path?fps=60" "$x" "$y"; then
      printf '%s\t%s\t%s\t60\t-\t-\t-\t%s\t%s\t-\t-\t-\tpointer-unavailable\n' \
        "$revision" "$source" "$target" "$expected_x" "$expected_y" >>"$output"
      gate_failed=1
      break
    fi
    if [[ $target == "$linux" ]]; then
      cursor=$(guest "$linux" 'DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority xdotool getmouselocation --shell' |
        awk -F= '$1=="X"{x=$2} $1=="Y"{y=$2} END{print x "\t" y}')
    else
      cursor=$(windows_cursor)
    fi
    IFS=$'\t' read -r actual_x actual_y <<<"$cursor"
    [[ $actual_x =~ ^-?[0-9]+$ && $actual_y =~ ^-?[0-9]+$ ]]
    error=$(awk -v x="$((actual_x - expected_x))" -v y="$((actual_y - expected_y))" 'BEGIN {printf "%.3f", sqrt(x*x+y*y)}')
    status=pointer-pass
    if ! awk -v error="$error" 'BEGIN {exit !(error <= 3)}'; then
      status=pointer-fail
      gate_failed=1
    fi
    printf '%s\t%s\t%s\t60\t-\t-\t-\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$revision" "$source" "$target" "$expected_x" "$expected_y" "$actual_x" "$actual_y" "$error" "$status" >>"$output"
  done
}

step=measure-windows
measure "$linux" $physical "$windows_id" "$scratch/windows-monitor.json.tsv"
step=measure-ubuntu
measure $physical "$linux" "$linux_id" "$scratch/linux-monitor.json.tsv"
step=measure-local
measure "$linux" "$linux" "$linux_id" "$scratch/linux-monitor.json.tsv"
measure $physical $physical "$windows_id" "$scratch/windows-monitor.json.tsv"
step=performance-gate
(( gate_failed == 0 ))
step=complete
