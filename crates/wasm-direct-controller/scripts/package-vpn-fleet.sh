#!/usr/bin/env bash
set -euo pipefail

seed=${1:?Pass the prepared release script directory}
work=${2:?Pass the completed remote build directory}
release=${3:?Pass the candidate release number}
out=${4:?Pass a new script output directory inside the checkout}
root=$(git rev-parse --show-toplevel)
out=$(realpath -m "$out")
[[ $out == "$root/"* && $release =~ ^[0-9]+$ ]]
[[ $work =~ ^/mnt/build/connected-data-lake/target/conductor/vpn-fleet\.[[:alnum:]]+$ ]]
host=datax-u2-1-b
mkdir -- "$out"
for script in package-release package-linux package-macos package-windows prepare-release; do
  sed -e "s/2026\.11\.633\.0/2026.11.$release.0/g"     -e "s/conductor631-release-bundle/conductor$release-release-bundle/g"     "$seed/$script" >"$out/$script"
done
scp -q -o BatchMode=yes "$out"/package-* "$out/prepare-release" "$seed/prior-installers.tsv" "$host:$work/"
ssh -o BatchMode=yes "$host" "set -eu
  for file in '$work'/logs/*.status; do test \"\$(cat \"\$file\")\" = 0; done
  printf '%s\\n' 0 >'$work/build.status'
  sh '$work/package-release' '$work'
  jq -e 'length==12 and all(.[];.version==\"2026.11.$release.0\")' '$work/store/downloads/manifest.json' >/dev/null"
