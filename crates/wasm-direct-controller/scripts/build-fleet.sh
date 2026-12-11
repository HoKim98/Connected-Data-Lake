#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
fleet=crates/wasm-direct-controller/scripts
revision=$(git rev-parse --verify "${1:?Pass the candidate commit}^{commit}")
version=${2:?Pass the candidate release number}
dir=${3:?Pass a new output directory inside the checkout}
[[ $# == 3 && $version =~ ^[0-9]+$ ]]
dir=$(realpath -m "$dir")
[[ $dir == "$root/"* ]]
seed=${VPN_FLEET_SEED:-$root/$fleet/fleet-driver}
source_base=${VPN_FLEET_SOURCE_BASE:-699469acdaa}
# The seed, the builder and its paths come from MEMORY (site.sh).
. "$root/hack/controller/measure/site.sh"
trap cdl_site_close EXIT
remote_seed=${VPN_FLEET_REMOTE_SEED:-${CDL_REMOTE_SEED:?}}

mkdir -- "$dir"
build_status=0
bash "$fleet/build-vpn-fleet.sh" "$source_base" "$revision" "$remote_seed" >"$dir/build.log" || build_status=$?
remote_work=$(head -n 1 "$dir/build.log")
if [[ $remote_work =~ ^${CDL_BUILD_ROOT:?}/conductor/vpn-fleet\.[[:alnum:]]+$ ]]; then
  printf '%s\n' "$remote_work"
else
  build_status=1
fi
if (( build_status )); then
  tail -n 20 "$dir/build.log" >&2
  exit "$build_status"
fi

if ! bash "$fleet/package-vpn-fleet.sh" "$seed" "$remote_work" "$version" "$dir/packages" >"$dir/package.log" 2>&1; then
  tail -n 30 "$dir/package.log" >&2
  exit 1
fi
