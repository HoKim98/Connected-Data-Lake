#!/usr/bin/env bash
set -euo pipefail

[[ $# == 1 ]] || { printf 'Usage: %s CANDIDATE_COMMIT\n' "$0" >&2; exit 2; }
root=$(git rev-parse --show-toplevel)
cd "$root"
fleet=$root/crates/wasm-direct-controller/scripts
seed=$fleet/fleet-driver
revision=$(git rev-parse --verify "$1^{commit}")
candidate=648
memory=${VPN_MEMORY_ORIGIN:-http://memory.hoya.svc.ops.openark}
destination=memory/live/conductor/files/20261207-conductor-vpn-paths/gate-$revision.tsv
exec 8>"$(git rev-parse --git-common-dir)/vpn-fleet.lock"
flock -n 8
umask 077
scratch=$(mktemp -d "$root/.gate-596.XXXXXX")
out=$scratch/driver
mkdir "$out"
output=$scratch/gate.tsv
devices=(ubuntu ubuntu-arm64 macos windows windows-arm64 desktop-h-preview)
source "$seed/guest-functions"
printf 'check\trelease\tround\tdevice\trelay_http\tvpn_http\tconnected\tvalue\n' >"$output"
remote_work=
prepared=0
switched=0
stopped=0
step=build

record() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >>"$output"
}

start_linux() {
  guest ubuntu 'sudo -n systemctl start wasm-direct-controller && systemctl is-active --quiet wasm-direct-controller'
}

cleanup() {
  local status=$?
  trap - EXIT
  if (( status )); then
    record failure "$candidate" - - - - - "$step:$status"
    [[ ! -s $scratch/build.log ]] || tail -n 12 "$scratch/build.log" >&2
  fi
  if (( stopped )); then start_linux || status=1; fi
  if (( switched )); then
    if bash "$out/switch-fleet" 621 rollback && bash "$out/switch-fleet" 621 baseline; then
      record restore 621 - fleet - - - verified
    else
      record restore 621 - fleet - - - failed
      status=1
    fi
  fi
  if (( prepared )); then bash "$out/cleanup-fleet" || status=1; fi
  if [[ -s $out/staging.patch.json ]]; then
    bash "$out/restore-stage" || status=1
  fi
  if [[ -n $remote_work ]]; then
    ssh -o BatchMode=yes "$builder" "rm -rf -- '$remote_work'" || status=1
  fi
  record exit "$candidate" - - - - - "$status"
  if curl -fsS --max-time 30 -X PUT -H 'X-Player: conductor' -H 'Content-Type: text/plain' \
       --data-binary @"$output" "$memory/api/v2/$destination" >/dev/null &&
     curl -fsS --max-time 30 "$memory/raw/$destination" >"$scratch/readback.tsv" &&
     cmp -s "$output" "$scratch/readback.tsv"; then
    printf 'MEMORY readback verified for %s\n' "$revision"
    rm -rf -- "$scratch"
  else
    printf 'Evidence readback failed for %s\n' "$revision" >&2
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s build %s as %s\n' "$(TZ=Asia/Seoul date '+%F %T KST')" "$revision" "$candidate"
build_status=0
bash "$fleet/build-fleet.sh" "$revision" "$candidate" "$scratch/build" >"$scratch/build.log" 2>&1 || build_status=$?
path=$(head -n 1 "$scratch/build.log")
if [[ $path =~ ^/mnt/build/connected-data-lake/target/conductor/vpn-fleet\.[[:alnum:]]+$ ]]; then
  remote_work=$path
fi
(( build_status == 0 ))
[[ -n $remote_work ]]

step=stage
for script in guest-functions stage-matched stage-release restore-stage switch-fleet switch-linux switch-macos check-windows-package windows-535 cleanup-fleet probe probe-local-vpn; do
  sed "s/633/$candidate/g" "$seed/$script" >"$out/$script"
done
# Use the actual preflight staging reference during restoration.
sed -i '/^baseline=/c\baseline=$(cat "$d/staging-before")' "$out/restore-stage"
# Prevent release update checks from replacing measured trial executables.
sed -i 's/--relay --share/--relay --no-update --share/' "$out/switch-linux"
cp "$seed/public-621.json" "$out/"
printf '%s\n' "$remote_work" >"$out/remote-path"
bash "$out/stage-release"
prepared=1
for device in "${devices[@]}"; do
  bash "$out/stage-matched" "$device"
done
bash "$out/switch-fleet" 621 baseline

measure() {
  local version=$1 round=$2 relay vpn device peer_count _stamp _version _round _time _id _peers _vpn lines
  bash "$out/probe" "$out" "$version" "$round" >"$out/relay.tsv"
  bash "$out/probe-local-vpn" "$out" "$version" "local-$round"
  [[ $(wc -l <"$out/relay.tsv") == 6 ]]
  while IFS=$'\t' read -r _stamp _version _round device relay _time _id _peers _vpn; do
    local prefix="$out/$version-local-$round-$device"
    # Probe-local-vpn uses its own directory so it cannot overwrite Relay data.
    read -r vpn _time <"$prefix.vpn.result"
    peer_count=$(jq -er '.peers | select(type=="array" or type=="object") |
      [.[] | select(.connected == true)] | length' "$prefix.vpn.json") || peer_count=NA
    record fleet "$version" "$round" "$device" "${relay:-000}" "${vpn:-000}" "$peer_count" "${_vpn:-000}"
  done <"$out/relay.tsv"
  lines=$(bash "$fleet/gate-console.sh" "$scratch/topology" topology) || lines=NA
  record vpn-lines "$version" "$round" desktop-h-preview - - - "$lines"
}

offline_snapshot() {
  local version=$1 phase=$2 node state command
  for node in ubuntu-arm64 macos windows windows-arm64 desktop-h-preview; do
    command=curl
    case "$node" in windows*|desktop-h-preview) command=curl.exe ;; esac
    state=$(guest "$node" "$command -fsSm 8 http://127.0.0.1:17832/v1/workspace" | jq -er '
      .controllers["5d6d430f-21fd-40e4-a771-f99031823062"] |
      if . == null then "missing" elif .stopped or
        (now*1000-(.lastSeen//0)>90000) then "offline" else "online" end') || state=unavailable
    record offline "$version" "$phase" "$node" - - - "$state"
  done
}

for round in 1 2 3; do
  for version in 621 "$candidate"; do
    step=switch-$version-$round
    switched=1
    bash "$out/switch-fleet" "$version" "$round"
    sleep 180
    step=measure-$version-$round
    measure "$version" "$round"
    if [[ $round == 3 ]]; then
      step=offline-$version
      offline_snapshot "$version" before
      stopped=1
      guest ubuntu 'sudo -n systemctl stop wasm-direct-controller && test "$(systemctl show -p MainPID --value wasm-direct-controller)" = 0 && test "$(systemctl show -p ActiveState --value wasm-direct-controller)" = inactive'
      sleep 120
      offline_snapshot "$version" stopped-120
      start_linux
      stopped=0
      sleep 30
      offline_snapshot "$version" restored
      step=fps-$version
      if bash "$fleet/gate-console.sh" "$scratch/fps" fps >"$scratch/fps.tsv"; then
        while IFS=$'\t' read -r fps value; do
          record display-fps "$version" "$fps" desktop-h-preview - - - "$value"
        done <"$scratch/fps.tsv"
      else
        record display-fps "$version" - desktop-h-preview - - - unavailable
      fi
    fi
  done
done

# Compare each device with its own adjacent 621 run. Missing or malformed
# observations cannot make a candidate eligible for visual review.
decision=retain-621
if awk -F '\t' -v candidate="$candidate" '
  $1=="fleet" || $1=="vpn-lines" || $1=="display-fps" {
    key=$1 SUBSEP $3 SUBSEP $4
    if (++seen[key,$2]!=1) bad=1
    if ($2==candidate) counts[$1]++
    if ($1=="fleet") {
      if ($5!=200 || $6!=200 || $8!=200 || $7 !~ /^[0-9]+$/) bad=1
      values[key,$2]=$7+0
    } else {
      if ($8 !~ /^[0-9]+([.][0-9]+)?$/ || $8<=0) bad=1
      values[key,$2]=$8+0
    }
    keys[key]=1
  }
  $1=="offline" {
    if (++offline[$2,$3,$4]!=1) bad=1
    if ($8!=($3=="stopped-120"?"offline":"online")) bad=1
    offline_count[$2]++
  }
  END {
    for (k in keys)
      if (!seen[k,621] || !seen[k,candidate] || values[k,candidate]<values[k,621]) bad=1
    exit (bad || counts["fleet"]!=18 || counts["vpn-lines"]!=3 ||
      counts["display-fps"]!=2 || offline_count[621]!=15 || offline_count[candidate]!=15)
  }' "$output"; then
  decision=eligible-for-visual-review
fi
record decision "$candidate" - fleet - - - "$decision"
