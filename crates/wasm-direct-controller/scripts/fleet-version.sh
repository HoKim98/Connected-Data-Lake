#!/usr/bin/env bash
# Prints the package version of a fleet release, YEAR.MONTH.RELEASE.0 with the
# year and month of the build in KST, and refuses one that is not above every
# version already installed on a machine of the account (fleet-installed.txt).
# 교시: "결함은 늘 우리 코드 탓" The version was 2026.11.RELEASE.0 for every
# build, so release 635 stood below the 2026.11.649.0 MSIX that DESKTOP-G1FCDN8
# held since 12-08 and its kept installer refused the lower version.
set -euo pipefail
release=${1:?Pass the release number}
[[ $release =~ ^[0-9]+$ ]]
here=$(cd "$(dirname "$0")" && pwd)
version=$(TZ=Asia/Seoul date +%Y.%-m).$release.0
floor=$(grep -Ev '^(#|$)' "$here/fleet-installed.txt" | sort -V | tail -n 1)
if [[ $version == "$floor" || $(printf '%s\n%s\n' "$floor" "$version" | sort -V | tail -n 1) != "$version" ]]; then
  printf 'version %s is not above the installed %s\n' "$version" "$floor" >&2
  exit 1
fi
printf '%s\n' "$version"
