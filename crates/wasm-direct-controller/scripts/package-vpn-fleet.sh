#!/usr/bin/env bash
set -euo pipefail

seed=${1:?Pass the prepared release script directory}
work=${2:?Pass the completed remote build directory}
release=${3:?Pass the candidate release number}
out=${4:?Pass a new script output directory inside the checkout}
root=$(git rev-parse --show-toplevel)
out=$(realpath -m "$out")
[[ $out == "$root/"* && $release =~ ^[0-9]+$ ]]
version=$(bash "$(dirname "$0")/fleet-version.sh" "$release")
[[ $work =~ ^/mnt/build/connected-data-lake/target/conductor/vpn-fleet\.[[:alnum:]]+$ ]]
host=datax-u2-1-b
mkdir -- "$out"
for script in package-linux package-macos package-windows prepare-release repair-mac-x64 repair-mac-arm64; do
  sed -e "s/2026\.11\.633\.0/$version/g" \
    -e "s/conductor63[13]-release-bundle/conductor$release-release-bundle/g" \
    -e '/^@@ /,$d' "$seed/$script" >"$out/$script"
done
scp -q -o BatchMode=yes "$out"/package-* "$out"/repair-mac-* "$out/prepare-release" "$seed/prior-installers.tsv" "$host:$work/"
ssh -o BatchMode=yes "$host" sh -s -- "$work" "$release" "$version" <<'REMOTE'
set -eu
work=$1
release=$2
version=$3
trap 'vpn_package_exit=$?
if ! sh package-macos "$work" "$work/source" cleanup; then
  printf "%s\n" "macOS packaging workspace cleanup failed" >&2
  if test "$vpn_package_exit" = 0; then vpn_package_exit=1; fi
fi
if test "$vpn_package_exit" != 0; then
  for log in logs/package-*.log logs/repair-*.log packages/windows-*.log publish-store.log; do
    if test -s "$log"; then
      printf "%s\\n" "$log"
      tail -n 8 "$log"
    fi
  done
fi
exit "$vpn_package_exit"' EXIT
cd "$work"
for file in logs/*.status; do test "$(cat "$file")" = 0; done
printf '%s\n' 0 >build.status
if ! test -s packages/linux-arm64/linux-drivers-aarch64.json; then
  sh package-linux "$work" /mnt/build/connected-data-lake/target/conductor/lane365/final/catalog >logs/package-linux.log 2>&1
fi
if ! test -s packages/windows-aarch64/release.json; then
  sh package-windows "$work" x86_64 aarch64 >logs/package-windows.log 2>&1
fi
if ! test -s packages/macos-x86_64/macos-drivers-x86_64.json; then
  if ! test -s packages/macos-x86_64-bundle/macos-drivers-x86_64.json; then
    sh package-macos "$work" "$work/source" >logs/package-macos.log 2>&1 ||
      test -s packages/macos-x86_64-bundle/macos-drivers-x86_64.json
  fi
  sh repair-mac-x64 "$work" "$work/source" >logs/repair-mac-x64.log 2>&1
fi
if ! test -s packages/macos-aarch64/macos-drivers-aarch64.json; then
  sh repair-mac-arm64 "$work" "$work/source" >logs/repair-mac-arm64.log 2>&1
fi
sh prepare-release "$work"
jq -e --arg version "$version" 'length==12 and all(.[];.version==$version)' \
  store/downloads/manifest.json >/dev/null
REMOTE
