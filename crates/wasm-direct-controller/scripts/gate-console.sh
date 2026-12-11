#!/usr/bin/env bash
set -euo pipefail

# Physical-console CDP lifecycle from the 633 gate. Use an isolated profile.
out=$1
operation=$2
port=19665
# The console origin and the physical device come from MEMORY (site.sh).
. "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)/hack/controller/measure/site.sh"
origin=${CDL_CONSOLE_ORIGIN:?}
wire=${GATE_WEBSOCAT:?Set the websocat program}
device=$(cdl_fleet_where kind physical)
device_id=$(cdl_fleet id "$device")
kind=physical
mode=production
mkdir -p "$out"
run_guest() {
  ssh -nT -o BatchMode=yes -o ConnectTimeout=8 "$device" "$1"
}
ps_guest() {
  local encoded
  encoded=$(iconv -f UTF-8 -t UTF-16LE | base64 -w0)
  run_guest "powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded"
}
cdp() { printf '%s\n' "$2" | timeout 12 "$wire" -q -B 4194304 -n1 -t "$1"; }
cleanup() {
  if [[ -n ${pagepid:-} ]]; then kill "$pagepid" 2>/dev/null || :; fi
  if [[ -n ${permission_session:-} ]]; then kill "$permission_session" 2>/dev/null || :; exec 9>&-; rm -f "$out/permission.pipe"; fi
  if [[ -n ${browser:-} && ${launched:-} == 1 ]]; then cdp "$browser" '{"id":1,"method":"Browser.close"}' >/dev/null 2>&1 || :; sleep 2; fi
  if [[ -n ${tunnel:-} ]]; then kill "$tunnel" 2>/dev/null || :; fi
  if [[ ${launched:-} != 1 ]]; then return; fi
  case "$kind" in
    windows|windows-arm64|physical)
      ps_guest <<'PS'
$dir=Join-Path $env:USERPROFILE 'Desktop\Agents\lane596-gate-browser'
Stop-ScheduledTask -TaskName Conductor596GateBrowser -ErrorAction SilentlyContinue
if (Get-ScheduledTask -TaskName Conductor596GateBrowser -ErrorAction SilentlyContinue) { schtasks.exe /delete /tn Conductor596GateBrowser /f; if ($LASTEXITCODE) { throw "KVM task deletion failed" } }
Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe'" | Where-Object {$_.CommandLine -like "*$dir*"} | ForEach-Object {Stop-Process -Id $_.ProcessId -ErrorAction SilentlyContinue}
if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop }
PS
      ;;
  esac
}
trap 'cleanup > "$out/$mode-cleanup.log" 2>&1' EXIT
trap 'exit 130' HUP INT TERM
    sed "s#@CONSOLE_ORIGIN@#$origin#" <<'PS' | ps_guest
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$dir=Join-Path $env:USERPROFILE 'Desktop\Agents\lane596-gate-browser'
if (Test-Path -LiteralPath $dir) { throw 'Existing test profile' }
$chrome=Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'
if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64" -or $env:PROCESSOR_ARCHITEW6432 -eq "ARM64") {$chrome=Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe"}
if (!(Test-Path -LiteralPath $chrome)) { throw 'Chrome executable unavailable' }
$args='--remote-debugging-port=9768 --disable-quic --disable-http2 --no-first-run --no-default-browser-check --renderer-process-limit=2 --kiosk --app=@CONSOLE_ORIGIN@/topology --user-data-dir="'+$dir+'"'
$a=New-ScheduledTaskAction -Execute $chrome -Argument $args
$p=New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
Register-ScheduledTask -TaskName Conductor596GateBrowser -Action $a -Principal $p | Out-Null
Start-ScheduledTask -TaskName Conductor596GateBrowser
PS
launched=1
  ssh -nNT -o BatchMode=yes -o ConnectTimeout=8 -o ExitOnForwardFailure=yes -L "127.0.0.1:$port:127.0.0.1:9768" "$device" > "$out/$mode-tunnel.log" 2>&1 &
tunnel=$!
for ((attempt=1;attempt<=110;attempt++)); do
  if curl -fsSm 8 "http://127.0.0.1:$port/json/version" > "$out/$mode-browser.json" 2>/dev/null; then break; fi
  sleep 1
done
browser=$(jq -er .webSocketDebuggerUrl "$out/$mode-browser.json")
mkfifo "$out/permission.pipe"
exec 9<>"$out/permission.pipe"
"$wire" -q -t "$browser" <"$out/permission.pipe" >"$out/permission-session.jsonl" 2>"$out/permission.err" &
permission_session=$!
for name in local-network-access local-network loopback-network; do
 jq -nc --arg name "$name" --arg origin "$origin" '{id:55,method:"Browser.setPermission",params:{permission:{name:$name},setting:"granted",origin:$origin}}' >&9
done
page_url() { printf 'ws://127.0.0.1:%s/devtools/page/%s' "$port" "$1"; }
target=$(curl -fsSm 30 "http://127.0.0.1:$port/json/list" | jq -er '[.[]|select(.type=="page")][0].id')
page=$(page_url "$target")
coproc PAGEWIRE { exec "$wire" -qt -B 8388608 "$page"; }
pagepid=$PAGEWIRE_PID
exec 7>&"${PAGEWIRE[1]}"
writefd=7
exec 6<&"${PAGEWIRE[0]}"
readfd=6
request() {
 local method=$1 params=$2 rid=$RANDOM reply
 jq -nc --argjson id "$rid" --arg m "$method" --argjson p "$params" '{id:$id,method:$m,params:$p}' >&"$writefd"
 while IFS= read -r -t 55 -u "$readfd" reply; do
  if [[ $reply == *"\"id\":$rid,"* ]]; then printf '%s\n' "$reply" | jq -ce '.result // empty'; return; fi
 done
 return 1
}
evaluate() { request Runtime.evaluate "$(jq -nc --arg expr "$1" '{expression:$expr,returnByValue:true,awaitPromise:true}')" | jq -ce '.result.value'; }
request Page.bringToFront '{}' >/dev/null
cdp_value() {
  local expression=$1 value
  for _ in {1..20}; do
    if value=$(evaluate "$expression") && [[ $value != null ]]; then
      printf '%s\n' "$value"
      return
    fi
    sleep 2
  done
  return 1
}

case "$operation" in
  topology)
    cdp_value 'document.querySelector("svg.topology .graph-node") ? document.querySelectorAll("svg.topology path.graph-link.vpn").length : null'
    ;;
  fps)
    request Page.navigate "$(jq -nc --arg url "$origin/desktop" '{url:$url}')" >/dev/null
    for fps in 60 120; do
      cdp_value '(() => {
        const button = document.querySelector(document.querySelector("#desktop-performance")
          ? "[data-action=desktop-settings]"
          : "[data-action=desktop-connect][data-id='"$device_id"']");
        if (!button || button.disabled) return null;
        button.click();
        return true;
      })()' >/dev/null
      cdp_value "(() => {
        const form = document.querySelector('#desktop-settings-form');
        const submit = form?.querySelector('[type=submit]');
        if (!submit || submit.disabled) return null;
        const option = form.elements.fps.querySelector('[value=\"$fps\"]');
        if (!option || option.disabled) return 'unavailable';
        form.elements.fps.value = '$fps';
        form.elements.audio.checked = false;
        form.requestSubmit();
        return 'started';
      })()" >"$out/fps-$fps.status"
      if [[ $(cat "$out/fps-$fps.status") == '"unavailable"' ]]; then
        printf '%s\tNA\n' "$fps"
        continue
      fi
      cdp_value 'document.querySelector("#desktop-performance")?.dataset.sample ? true : null' >/dev/null
      sleep 10
      cdp_value '(() => {
        const sample = JSON.parse(document.querySelector("#desktop-performance")?.dataset.sample || "null");
        return Number.isFinite(sample?.fps) ? sample.fps : null;
      })()' >"$out/fps-$fps.value"
      printf '%s\t%s\n' "$fps" "$(cat "$out/fps-$fps.value")"
    done
    ;;
  *) exit 2 ;;
esac
