#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

CDL_BOOTSTRAP=
CDL_PACKAGE=
CDL_RELEASE=
CDL_OUTPUT=
CDL_PUBLISHER=
CDL_ORIGIN=${WASM_DIRECT_RELEASE_ORIGIN:-}
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || { printf 'Missing value: %s\n' "$1" >&2; exit 2; }
    case "$1" in
        --bootstrap) CDL_BOOTSTRAP=$2 ;;
        --package) CDL_PACKAGE=$2 ;;
        --release) CDL_RELEASE=$2 ;;
        --output) CDL_OUTPUT=$2 ;;
        --publisher) CDL_PUBLISHER=$2 ;;
        --origin) CDL_ORIGIN=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done

[ -s "$CDL_BOOTSTRAP" ] && [ -s "$CDL_PACKAGE" ] && [ -s "$CDL_RELEASE" ] \
    && [ -n "$CDL_OUTPUT" ] && [ -n "$CDL_PUBLISHER" ] && [ -n "$CDL_ORIGIN" ] \
    || { printf 'Required: --bootstrap --package --release --output --publisher --origin\n' >&2; exit 2; }
# 교시: "운영체제의 경우, x86_64, aarch64(Mac M1+ 포함) 의 두 주요 아키텍처를 반드시 지원한다."
case "$(basename -- "$CDL_OUTPUT")" in
    wasm-direct-installer-windows-11-x86_64.exe) CDL_ARCHITECTURE=x64 ;;
    wasm-direct-installer-windows-11-aarch64.exe) CDL_ARCHITECTURE=arm64 ;;
    *) printf 'Use the canonical Windows EXE file name.\n' >&2; exit 2 ;;
esac

# 교시: "모든 작업에 파이썬을 절대로 사용할 수 없다. 완전 금기 행위다. 스크립트는 모두 본쉘로 하고"
# The release metadata carries one JSON object on one line.
CDL_FULL_NAME=$(sed -n 's/.*"fullName":"\([A-Za-z0-9._]*\)".*/\1/p' "$CDL_RELEASE")
[ -n "$CDL_FULL_NAME" ] || { printf 'The release metadata names no fullName.\n' >&2; exit 2; }
# The WinGet catalog and installed package use the same release identity.
CDL_VERSION=${CDL_FULL_NAME#*_}
CDL_VERSION=${CDL_VERSION%%_*}
CDL_FAMILY=${CDL_FULL_NAME%%_*}_${CDL_FULL_NAME##*_}
CDL_BYTES=$(wc -c < "$CDL_PACKAGE" | tr -d ' ')
CDL_PACKAGE_SHA=$(sha256sum "$CDL_PACKAGE")
CDL_PACKAGE_SHA=${CDL_PACKAGE_SHA%% *}
CDL_METADATA=$(printf '{"bytes":%s,"fullName":"%s","source":"%s"}' "$CDL_BYTES" "$CDL_FULL_NAME" \
    "${CDL_ORIGIN%/}/downloads/blobs/$CDL_PACKAGE_SHA.blob")
mkdir -p "$(dirname -- "$CDL_OUTPUT")"
cat "$CDL_BOOTSTRAP" "$CDL_PACKAGE" > "$CDL_OUTPUT"
printf '%s%016x%s' "$CDL_METADATA" "${#CDL_METADATA}" 'DataPondPackage!' >> "$CDL_OUTPUT"
CDL_SHA=$(sha256sum "$CDL_OUTPUT")
CDL_SHA=${CDL_SHA%% *}

yaml_replacement() {
    printf '"%s"' "$(printf '%s' "$1" | sed -e 's/[\\"]/\\&/g')" | sed -e 's/[\\&|]/\\&/g'
}
CDL_WINGET=${CDL_OUTPUT%.exe}.winget
manifest() {
    sed \
        -e "s|@VERSION@|$(yaml_replacement "$CDL_VERSION")|g" \
        -e "s|@PUBLISHER@|$(yaml_replacement "$CDL_PUBLISHER")|g" \
        -e "s|@FAMILY@|$(yaml_replacement "$CDL_FAMILY")|g" \
        -e "s|@ARCHITECTURE@|$CDL_ARCHITECTURE|g" \
        -e "s|@URL@|$(yaml_replacement "${CDL_ORIGIN%/}/downloads/$(basename -- "$CDL_OUTPUT")")|g" \
        -e "s|@SHA256@|$CDL_SHA|g" \
        "$1"
}
manifest "$CDL_DIRECTORY/../../deploy/controller/windows/winget.yaml" > "$CDL_WINGET"
manifest "$CDL_DIRECTORY/../../deploy/controller/windows/winget-rest.json" \
    > "$(dirname -- "$CDL_OUTPUT")/winget.json"
printf 'Prepared WinGet installer: %s\n' "$CDL_OUTPUT"
printf 'Prepared WinGet manifest: %s\n' "$CDL_WINGET"
