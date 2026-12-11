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
# The builder, its paths, the VM of the macOS packaging and the identity and
# origin of the packages come from MEMORY (site.sh); the scripts that run on
# the builder take them from the environment this one hands them.
. "$root/hack/controller/measure/site.sh"
trap cdl_site_close EXIT
[[ $work =~ ^${CDL_BUILD_ROOT:?}/conductor/vpn-fleet\.[[:alnum:]]+$ ]]
host=${CDL_BUILDER:?}
mac=$(cdl_fleet_where platform macos | head -n 1)
remote_env=(env "CDL_BUILD_ROOT=$CDL_BUILD_ROOT" "CDL_CONTROLLER_TARGET=${CDL_CONTROLLER_TARGET:?}"
  "CDL_VM_ROOT=$CDL_BUILD_ROOT/controller-vm" "CDL_VM_USER=$(cdl_fleet user "$mac")"
  "CDL_MAC_VM=$(cdl_fleet identity "$mac")" "CDL_VM_SH=${CDL_BUILD_WORKTREE:?}/hack/controller/measure/vm.sh"
  "CDL_STORE_IMPORTER=${CDL_STORE_IMPORTER:?}" "WASM_DIRECT_MSIX_IDENTITY=${CDL_MSIX_IDENTITY:?}" "WASM_DIRECT_RELEASE_ORIGIN=${CDL_RELEASE_ORIGIN:?}")
mkdir -- "$out"
for script in package-linux package-macos package-windows prepare-release repair-mac-x64 repair-mac-arm64; do
  sed -e "s/2026\.11\.633\.0/$version/g" \
    -e "s/conductor63[13]-release-bundle/conductor$release-release-bundle/g" \
    -e '/^@@ /,$d' "$seed/$script" >"$out/$script"
done
scp -q -o BatchMode=yes "$out"/package-* "$out"/repair-mac-* "$out/prepare-release" "$seed/prior-installers.tsv" "$host:$work/"
ssh -o BatchMode=yes "$host" "${remote_env[@]@Q}" sh -s -- "$work" "$release" "$version" <<'REMOTE'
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
  sh package-linux "$work" "$CDL_BUILD_ROOT/conductor/lane365/final/catalog" >logs/package-linux.log 2>&1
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
