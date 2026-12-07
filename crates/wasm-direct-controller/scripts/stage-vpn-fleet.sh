#!/usr/bin/env bash
set -euo pipefail

seed=${1:?Pass the prepared fleet driver directory}
work=${2:?Pass the completed package directory on the build host}
candidate=${3:?Pass the candidate release number}
out=${4:?Pass a new gate directory inside the checkout}
root=$(git rev-parse --show-toplevel)
out=$(realpath -m "$out")
[[ $out == "$root/"* && $candidate =~ ^[0-9]+$ && $candidate != 621 ]]
[[ $work =~ ^/mnt/build/connected-data-lake/target/conductor/vpn-fleet\.[[:alnum:]]+$ ]]
mkdir -- "$out"
export VPN_GATE_OUTPUT="$out"

# The prepared driver forms a matched switch and rollback for each of the
# six test devices. Its Windows rollback still uses the known 621 package.
for script in guest-functions stage-matched stage-release restore-stage switch-fleet switch-linux switch-macos check-windows-package windows-535 cleanup-fleet probe probe-local-vpn; do
  sed -e "s/633/$candidate/g"     -e 's@^d=/tmp/conductor-[^[:space:]]*$@d=${VPN_GATE_OUTPUT:?}@'     "$seed/$script" >"$out/$script"
done
sed -i '/^code=$(curl /,/^ssh .* | cmp /c\
expected="$d/manifest.origin.json"\n\
ssh -o BatchMode=yes "$host" "cat '\''$lane/store/downloads/manifest.json'\''" >"$expected"\n\
for attempt in $(seq 1 12); do\n\
  if curl -fsS --max-time 12 -H "X-Data-Pond-Staging: rebuild" -H "Cache-Control: no-cache" -o "$d/manifest.CANDIDATE.json" "$url" \&\& cmp -s "$expected" "$d/manifest.CANDIDATE.json"; then break; fi\n\
  sleep 5\n\
done\n\
cmp "$expected" "$d/manifest.CANDIDATE.json"
' "$out/stage-release"
sed -i "s/CANDIDATE/$candidate/g" "$out/stage-release"
cp -- "$seed/public-621.json" "$out/public-621.json"
printf '%s\n' "$work" >"$out/remote-path"
devices=(ubuntu ubuntu-arm64 macos windows windows-arm64 desktop-h-preview)
switched=0
prepared=0
cleanup() {
  local result=$?
  trap - EXIT
  if (( switched )); then
    bash "$out/switch-fleet" 621 rollback >"$out/rollback.tsv" || result=1
  fi
  if (( prepared )); then
    bash "$out/cleanup-fleet" >"$out/cleanup.tsv" || result=1
  fi
  if [[ -s $out/staging.patch.json ]]; then
    bash "$out/restore-stage" >"$out/restore-stage.log" 2>&1 || result=1
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
bash "$out/stage-release" >"$out/stage-release.log" 2>&1
while IFS=$'\t' read -r platform arch format digest url; do
  if ! curl -fsSIL --retry 3 --retry-all-errors --retry-max-time 45 --max-time 12 \
      -H 'X-Data-Pond-Staging: rebuild' -H 'Cache-Control: no-cache' "$url" >/dev/null; then
    printf 'Staged %s %s %s unavailable at %s\n' "$platform" "$arch" "$format" "$url" >&2
    exit 1
  fi
done <"$out/artifact-plan.tsv"
prepared=1
for device in "${devices[@]}"; do
  if ! bash "$out/stage-matched" "$device" >"$out/stage-$device.log" 2>&1; then
    tail -n 10 "$out/stage-$device.log" >&2
    exit 1
  fi
done
if [[ -n ${VPN_GATE_BISECT_REVISION:-} ]]; then
  measure="$root/crates/wasm-direct-controller/scripts/bisect-vpn-fleet.sh"
  if [[ ${VPN_GATE_BISECT_SAMPLE_BASELINE:-0} == 1 ]]; then
    bash "$out/switch-fleet" 621 baseline | tee "$out/switch-621-baseline.tsv"
    bash "$measure" --measure "$VPN_GATE_BISECT_BASELINE" "$out" 621 baseline "$VPN_GATE_BISECT_OUTPUT"
  fi
  switched=1
  bash "$out/switch-fleet" "$candidate" bisect | tee "$out/switch-$candidate-bisect.tsv"
  if ! bash "$measure" --measure "$VPN_GATE_BISECT_REVISION" "$out" "$candidate" bisect "$VPN_GATE_BISECT_OUTPUT"; then
    read -r desktop_status _ <"$out/$candidate-bisect-desktop-h-preview.vpn.result"
    [[ $desktop_status == 404 ]]
    awk -F '\t' '$1 != 200 {failed++} END {exit !(NR==6 && failed==1)}' "$out/$candidate-bisect-"*.vpn.result
    printf '%s\tRETRY_DESKTOP\t-\t-\t-\n' "$VPN_GATE_BISECT_REVISION" >>"$VPN_GATE_BISECT_OUTPUT"
    VPN_GATE_RESTART_DESKTOP=1 bash "$out/switch-fleet" "$candidate" retry | tee "$out/switch-$candidate-retry.tsv"
    bash "$measure" --measure "$VPN_GATE_BISECT_REVISION" "$out" "$candidate" retry "$VPN_GATE_BISECT_OUTPUT"
  fi
  exit
fi
switched=1
for round in 1 2 3; do
  for version in 621 "$candidate"; do
    bash "$out/switch-fleet" "$version" "$round" >"$out/switch-$version-$round.tsv"
    bash "$out/probe" "$out" "$version" "$round" >"$out/probe-$version-$round.tsv"
    if [[ $version == "$candidate" && $round == 1 && -n ${VPN_GATE_CAPTURE:-} ]]; then
      "$VPN_GATE_CAPTURE" "$out"
    fi
    if [[ $version == "$candidate" && $round == 1 && -n ${VPN_GATE_KVM_DRIVER:-} ]]; then
      for mode in production staging; do
        status=0
        bash "$root/crates/wasm-direct-webui/scripts/capture-vpn-console.sh" \
          "$VPN_GATE_KVM_DRIVER" "$out/capture-$mode" "$mode" \
          >"$out/capture-$mode.log" 2>&1 || status=$?
        printf '%s\t%s\n' "$mode" "$status" >>"$out/capture-status.tsv"
      done
    fi
    for result in "$out/$version-$round-"*.vpn.result; do
      name=${result##*/}
      printf '%s\t%s\t%s\t%s\n' "$version" "$round" "${name%.vpn.result}" "$(cat "$result")"
    done >>"$out/vpn-times.tsv"
  done
done

if [[ ${VPN_GATE_OFFLINE:-0} == 1 ]]; then
  sed -e "s/633/$candidate/g" \
    -e 's@^d=/tmp/conductor-[^[:space:]]*$@d=${VPN_GATE_OUTPUT:?}@' \
    "$seed/offline-relay" >"$out/offline-relay"
  # Let the periodic membership refresh observe the restarted fleet.
  sleep 35
  bash "$out/offline-relay" >"$out/offline-vpn.jsonl"
fi
