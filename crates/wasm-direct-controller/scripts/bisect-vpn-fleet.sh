#!/usr/bin/env bash
set -euo pipefail

measure() {
  local revision=$1 dir=$2 version=$3 phase=$4 output=$5
  local file name http seconds body peers sum=0 count=0 failed=0
  local -a results
  sleep 180
  bash "$dir/probe-local-vpn" "$dir" "$version" "$phase"
  results=("$dir/$version-$phase-"*.vpn.result)
  [[ ${#results[@]} == 6 && -f ${results[0]} ]]
  for file in "${results[@]}"; do
    name=${file##*/}
    name=${name#"$version-$phase-"}
    name=${name%.vpn.result}
    IFS=$'\t' read -r http seconds <"$file"
    body=${file%.result}.json
    if [[ $http == 200 ]] && peers=$(jq -er '
      .peers | if type == "array" or type == "object" then
        [.[] | if (.connected | type) == "boolean" then
          select(.connected)
        else error("invalid peer state") end] | length
      else error("invalid peer list") end' "$body"); then
      sum=$((sum + peers))
      count=$((count + 1))
    else
      peers=NA
      failed=1
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$revision" "$name" "$http" "$seconds" "$peers" >>"$output"
  done
  [[ $failed == 0 && $count == 6 ]]
  printf '%s\tTOTAL\t-\t-\t%s\n' "$revision" "$sum" >>"$output"
}

if [[ ${1:-} == --measure ]]; then
  shift
  measure "$@"
  exit
fi

root=$(git rev-parse --show-toplevel)
cd "$root"
fleet=crates/wasm-direct-controller/scripts
controller=crates/wasm-direct-controller
upper=$(git rev-parse --verify "${1:?Pass the candidate commit}^{commit}")
baseline=$(git rev-parse --verify "${VPN_621_COMMIT:?Set the verified 621 source commit}^{commit}")
seed=${VPN_FLEET_SEED:-$root/$fleet/fleet-driver}
remote_seed=${VPN_FLEET_REMOTE_SEED:?Set the prepared remote fleet build directory}
source_base=${VPN_FLEET_SOURCE_BASE:?Set the prepared remote source revision}
range_base=$(git merge-base "$baseline" "$upper")
if [[ $range_base != "$baseline" ]]; then
  range_base=$(git rev-list --first-parent --max-count=1 \
    --before="$(git show -s --format=%cI "$baseline")" "$upper" "^$range_base")
  [[ -n $range_base ]]
  printf '621 source %s is on a release branch; testing after %s on the candidate branch\n' \
    "$baseline" "$range_base"
fi
[[ $baseline != "$upper" ]]
exec 9>"$(git rev-parse --git-common-dir)/vpn-fleet.lock"
flock -n 9
scratch=$(mktemp -d "$root/.vpn-bisect.XXXXXX")
output=$scratch/bisect.tsv
# The MEMORY origin, the builder and its paths come from site.sh.
. "$root/hack/controller/measure/site.sh"
memory=${VPN_MEMORY_ORIGIN:-$CDL_MEMORY_ORIGIN}
destination=memory/live/conductor/files/20261207-conductor-vpn-paths/bisect.tsv
if [[ ${VPN_FLEET_MEASURE_ONLY:-0} == 1 ]]; then
  destination=${destination%/*}/637-peers.tsv
fi
host=${CDL_BUILDER:?}
remote_work=
cleanup() {
  local status=$?
  trap - EXIT
  cdl_site_close
  if (( status )); then
    printf '%s\tFAILED\t-\t-\t%s\n' "${revision:-$upper}" "$status" >>"$output"
    for log in "$scratch"/{build,package,stage}.log; do
      [[ ! -s $log ]] || tail -n 15 "$log" >&2
    done
  fi
  if [[ -n $remote_work ]]; then
    ssh -o BatchMode=yes "$host" "rm -rf -- '$remote_work'" || status=1
  fi
  if curl -fsS --max-time 30 -X PUT -H 'X-Player: conductor' \
      --data-binary @"$output" "$memory/api/v2/$destination" >/dev/null &&
    [[ $(curl -fsS --max-time 30 "$memory/raw/$destination" | sha256sum) == "$(sha256sum <"$output")" ]]; then
    rm -rf -- "$scratch"
  else
    printf 'Evidence archive failed: %s\n' "$output" >&2
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'commit\tdevice\thttp\tseconds\tconnected\n' >"$output"


trial() {
  local revision=$1 version=$2 dir=$scratch/$1 build_status
  printf '%s build %s as %s\n' "$(date -u +%FT%TZ)" "$revision" "$version"
  build_status=0
  bash "$fleet/build-vpn-fleet.sh" "$source_base" "$revision" "$remote_seed" >"$scratch/build.log" || build_status=$?
  remote_work=$(head -n 1 "$scratch/build.log")
  [[ $remote_work =~ ^${CDL_BUILD_ROOT:?}/conductor/vpn-fleet\.[[:alnum:]]+$ ]] || {
    remote_work=
    return 1
  }
  if (( build_status )); then
    tail -n 20 "$scratch/build.log" >&2
    return "$build_status"
  fi
  printf '%s package %s\n' "$(date -u +%FT%TZ)" "$version"
  bash "$fleet/package-vpn-fleet.sh" "$seed" "$remote_work" "$version" "$dir-packages" >"$scratch/package.log"
  printf '%s stage and measure %s\n' "$(date -u +%FT%TZ)" "$version"
  VPN_GATE_BISECT_BASELINE="$baseline" VPN_GATE_BISECT_SAMPLE_BASELINE="${sample_baseline:-0}" \
    VPN_GATE_BISECT_REVISION="$revision" VPN_GATE_BISECT_OUTPUT="$output" \
    bash "$fleet/stage-vpn-fleet.sh" "$seed" "$remote_work" "$version" "$dir" >"$scratch/stage.log"
  ssh -o BatchMode=yes "$host" "rm -rf -- '$remote_work'"
  remote_work=
}

if [[ ${VPN_FLEET_MEASURE_ONLY:-0} == 1 ]]; then
  trial "$upper" 637
  exit
fi

release=638
sample_baseline=1
if [[ -n ${VPN_621_BASELINE_SHA256:-} ]]; then
  curl -fsS --max-time 30 "$memory/raw/${destination%/*}/621-local-baseline.tsv" >"$scratch/baseline.tsv"
  [[ $(sha256sum <"$scratch/baseline.tsv") == "$VPN_621_BASELINE_SHA256  -" ]]
  awk -F '\t' -v revision="$baseline" '
    NR == 1 { next }
    $1 != revision { invalid=1; next }
    $2 == "TOTAL" { total=$5; totals++; next }
    $3 != 200 || $5 !~ /^[0-9]+$/ || seen[$2]++ { invalid=1; next }
    { devices++; sum+=$5 }
    END { exit !(devices==6 && totals==1 && total ~ /^[0-9]+$/ && total==sum && !invalid) }
  ' "$scratch/baseline.tsv"
  cp -- "$scratch/baseline.tsv" "$output"
  sample_baseline=0
fi
trial "$upper" "$release"
sample_baseline=0
threshold=$(awk -F '\t' -v rev="$baseline" '$1==rev && $2=="TOTAL"{print $5}' "$output")
total=$(awk -F '\t' -v rev="$upper" '$1==rev && $2=="TOTAL"{print $5}' "$output")
[[ $threshold =~ ^[0-9]+$ && $total =~ ^[0-9]+$ && $total -lt $threshold ]]
good=$range_base
bad=$(git rev-list --first-parent -1 "$upper" "^$range_base" -- "$controller/src" "$controller/Cargo.toml")
[[ -n $bad ]]
while :; do
  # rev-list supplies the same midpoint weighting as git bisect without
  # checking out revisions or changing the caller's Git bisect state.
  revision=$(git rev-list --bisect "$bad" "^$good" -- "$controller/src" "$controller/Cargo.toml")
  [[ -n $revision ]]
  if [[ $revision == "$bad" ]]; then
    printf '%s\tFIRST_BAD\t-\t-\t-\n' "$bad" >>"$output"
    break
  fi
  release=$((release + 1))
  trial "$revision" "$release"
  total=$(awk -F '\t' -v rev="$revision" '$1==rev && $2=="TOTAL"{print $5}' "$output")
  [[ $total =~ ^[0-9]+$ ]]
  if (( total < threshold )); then bad=$revision; else good=$revision; fi
done
