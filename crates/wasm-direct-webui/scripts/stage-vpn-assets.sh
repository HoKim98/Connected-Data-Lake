#!/usr/bin/env bash
set -euo pipefail

# Apply the VPN change to the assets actually served in production, so the
# staging image preserves console changes made on other branches.
changes=${1:?Pass the VPN asset patch}
output=${2:?Pass a new results directory inside the checkout}
root=$(git rev-parse --show-toplevel)
output=$(realpath -m "$output")
[[ $output == "$root/"* ]]
mkdir -- "$output"

namespace=vine
production=wasm-direct-console-frontend-accounts
staging=wasm-direct-console-staging
# The console origin, the builder and its paths come from MEMORY (site.sh).
. "$(git rev-parse --show-toplevel)/hack/controller/measure/site.sh"
origin=${CDL_CONSOLE_ORIGIN:?}
host=${CDL_BUILDER:?}
asset_root=crates/wasm-direct-webui/assets
assets=(app.js presentation.js style.css topology.js)

public_image() {
  kubectl -n "$namespace" get deployment "$1" -o json |
    jq -er '.spec.template.spec.volumes[] | select(.name=="public") | .image.reference'
}
base=$(public_image "$production")
previous=$(public_image "$staging")
repository=${base%@*}
tag=$repository:conductor-vpn-$(sha256sum "$changes" | cut -c1-12)
mkdir -p "$output/context/$asset_root"
for asset in "${assets[@]}"; do
  curl -fsS --max-time 10 "$origin/assets/$asset" -o "$output/context/$asset_root/$asset"
done
cp -- "$changes" "$output/assets.patch"
test -s "$output/assets.patch"
(cd "$output/context" && patch -p1 --fuzz=0 --batch --forward -i ../assets.patch)
for state in l3_direct vpn_direct via down; do
  grep -Fq "$state:" "$output/context/$asset_root/presentation.js"
  grep -Fq ".vpn.$state{" "$output/context/$asset_root/style.css"
done
printf 'FROM %s\nCOPY --chmod=0755 %s/ /assets/\n' "$base" "$asset_root" >"$output/context/Containerfile"
digest=$(
  tar -C "$output/context" -cf - Containerfile "$asset_root" |
    ssh -o BatchMode=yes "$host" "set -eu
      work=\$(mktemp -d '${CDL_BUILD_ROOT:?}'/conductor/console-vpn.XXXXXX)
      trap 'rm -rf -- \"\$work\"' EXIT
      tar -xf - -C \"\$work\"
      buildah bud --pull=missing -t '$tag' \"\$work\" >&2
      buildah push --digestfile \"\$work/digest\" '$tag' 'docker://$tag' >&2
      cat \"\$work/digest\"" 2>"$output/build.log"
)
[[ $digest =~ ^sha256:[[:xdigit:]]{64}$ ]]
reference=$repository@$digest
index=$(kubectl -n "$namespace" get deployment "$staging" -o json |
  jq -er '.spec.template.spec.volumes | map(.name) | index("public")')
path=/spec/template/spec/volumes/$index/image/reference
patch_image() {
  local old=$1 new=$2
  kubectl -n "$namespace" patch deployment "$staging" --type=json -p "$(
    jq -cn --arg old "$old" --arg new "$new" --arg path "$path" '
      [{op:"test",path:$path,value:$old},{op:"replace",path:$path,value:$new}]'
  )"
}
printf '%s\n%s\n' "$previous" "$reference" >"$output/images.txt"
patch_image "$previous" "$reference"
restore() {
  local status=$?
  trap - EXIT
  cdl_site_close
  if (( status != 0 )); then
    patch_image "$reference" "$previous"
    kubectl -n "$namespace" rollout status deployment/"$staging" --timeout=180s
  fi
  exit "$status"
}
trap restore EXIT
kubectl -n "$namespace" rollout status deployment/"$staging" --timeout=180s
for asset in "${assets[@]}"; do
  curl -fsS --retry 4 --retry-all-errors --retry-delay 2 --max-time 10 -H 'X-Data-Pond-Staging: rebuild' "$origin/assets/$asset" -o "$output/$asset"
  cmp "$output/context/$asset_root/$asset" "$output/$asset"
done
