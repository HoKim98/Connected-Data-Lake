#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

CDL_SOURCE=
CDL_STAGING=
CDL_OUTPUT=
CDL_MAKEAPPX=
CDL_RUNTIME=
CDL_CRT=
CDL_TAP=
CDL_BOOTSTRAP=
CDL_IDENTITY=${WASM_DIRECT_MSIX_IDENTITY:-}
CDL_PUBLISHER=${WASM_DIRECT_MSIX_PUBLISHER:-}
CDL_PUBLISHER_NAME=${WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME:-}
CDL_ORIGIN=${WASM_DIRECT_RELEASE_ORIGIN:-https://get.mobilex.kr}
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CDL_ENV_FILE=$CDL_DIRECTORY/../../.env
CDL_VERSION=
CDL_ARCH=x86_64
CDL_LOG=
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || { printf 'Missing value: %s\n' "$1" >&2; exit 2; }
    case "$1" in
        --source) CDL_SOURCE=$2 ;;
        --staging) CDL_STAGING=$2 ;;
        --output) CDL_OUTPUT=$2 ;;
        --makeappx) CDL_MAKEAPPX=$2 ;;
        --runtime) CDL_RUNTIME=$2 ;;
        --crt) CDL_CRT=$2 ;;
        --tap) CDL_TAP=$2 ;;
        --bootstrap) CDL_BOOTSTRAP=$2 ;;
        --env-file) CDL_ENV_FILE=$2 ;;
        --version) CDL_VERSION=$2 ;;
        --arch) CDL_ARCH=$2 ;;
        --log) CDL_LOG=$2 ;;
        --origin) CDL_ORIGIN=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

if [ -f "$CDL_ENV_FILE" ]; then
    CDL_ENV_FILE=$(CDPATH= cd -- "$(dirname -- "$CDL_ENV_FILE")" && pwd)/$(basename -- "$CDL_ENV_FILE")
    . "$CDL_ENV_FILE"
fi
CDL_IDENTITY=${CDL_IDENTITY:-${WASM_DIRECT_MSIX_IDENTITY:-}}
CDL_PUBLISHER=${CDL_PUBLISHER:-${WASM_DIRECT_MSIX_PUBLISHER:-}}
CDL_PUBLISHER_NAME=${CDL_PUBLISHER_NAME:-${WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME:-}}

# Windows requires the unsigned marker to be the last publisher field.
CDL_UNSIGNED_NAMESPACE=OID.2.25.311729368913984317654407730594956997722=1
case "$CDL_PUBLISHER" in
    *"$CDL_UNSIGNED_NAMESPACE") ;;
    *"$CDL_UNSIGNED_NAMESPACE"*) fail 'The unsigned publisher marker must be the last field.' ;;
    ?*) CDL_PUBLISHER="$CDL_PUBLISHER, $CDL_UNSIGNED_NAMESPACE" ;;
    *) fail 'The Windows package publisher is required.' ;;
esac

[ -n "$CDL_SOURCE" ] && [ -n "$CDL_STAGING" ] && [ -n "$CDL_OUTPUT" ] \
    && [ -n "$CDL_MAKEAPPX" ] && [ -n "$CDL_RUNTIME" ] \
    && [ -n "$CDL_CRT" ] && [ -n "$CDL_TAP" ] && [ -n "$CDL_IDENTITY" ] \
    && [ -n "$CDL_PUBLISHER" ] && [ -n "$CDL_PUBLISHER_NAME" ] \
    && [ -n "$CDL_VERSION" ] && [ -s "$CDL_BOOTSTRAP" ] \
    || fail 'Required: --source --runtime --crt --tap --staging --output --makeappx --version --bootstrap and WASM_DIRECT_MSIX_IDENTITY, WASM_DIRECT_MSIX_PUBLISHER, WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME in the environment or .env'
# 교시: "운영체제의 경우, x86_64, aarch64(Mac M1+ 포함) 의 두 주요 아키텍처를 반드시 지원한다."
case "$CDL_ARCH" in
    x86_64) CDL_PACKAGE_ARCH=x64; CDL_RUNTIME_ARCH=x86_64; CDL_METADATA_NAME=controller-windows.json ;;
    aarch64) CDL_PACKAGE_ARCH=arm64; CDL_RUNTIME_ARCH=arm64; CDL_METADATA_NAME=controller-windows-aarch64.json ;;
    *) fail "Invalid Windows architecture: $CDL_ARCH" ;;
esac
[ "$(basename -- "$CDL_OUTPUT")" = "wasm-direct-installer-windows-11-$CDL_ARCH.msix" ] \
    || fail 'Use the canonical Windows MSIX file name.'
[ -x "$CDL_MAKEAPPX" ] || fail "MakeAppx does not exist: $CDL_MAKEAPPX"
CDL_ASSETS=$CDL_DIRECTORY/../../deploy/controller/windows/msix
CDL_SOURCE=$(CDPATH= cd -- "$CDL_SOURCE" && pwd -P)
mkdir -p "$CDL_STAGING/Assets" "$(dirname -- "$CDL_OUTPUT")"
CDL_STAGING=$(CDPATH= cd -- "$CDL_STAGING" && pwd -P)
CDL_OUTPUT=$(CDPATH= cd -- "$(dirname -- "$CDL_OUTPUT")" && pwd -P)/$(basename -- "$CDL_OUTPUT")
CDL_LOG=${CDL_LOG:-$CDL_STAGING/makeappx.log}
mkdir -p "$(dirname -- "$CDL_LOG")"
CDL_MAPPING=$CDL_STAGING/package.map
printf '[Files]\r\n' > "$CDL_MAPPING"

mapped_file() {
    mkdir -p "$(dirname -- "$CDL_STAGING/$2")"
    cp -f "$1" "$CDL_STAGING/$2"
    printf '"%s" "%s"\r\n' \
        "$(wslpath -w "$CDL_STAGING/$2")" "$2" >> "$CDL_MAPPING"
}

# 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에 없어야 한다."
# The resident reads its settings file and runs on the defaults while that
# file stands absent, so the package carries zero configuration template.
mapped_file "$CDL_SOURCE/manifest.json" manifest.json
# 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
# 하는 것을 포함한다." The engine library of the resident joins the package
# where the source manifest names its row, beside the resident as the row of
# the controller; a source without that row packages as it stands. The
# resident row, where the source names it, packages as the controller in
# place of the whole executable, whose row stays the release a rollout
# starts from the temporary directory.
CDL_RESIDENT_ENTRY=
for CDL_KIND in wasm-direct-controller-resident wasm-direct-controller \
    wasm-direct-controller-engine winfsp; do
    CDL_ENTRY=$(grep -F "\"kind\":\"$CDL_KIND\"" "$CDL_SOURCE/manifest.json" \
        | grep -F '"platform":"windows"' | grep -F "\"arch\":\"$CDL_ARCH\"" || :)
    case "$CDL_KIND:$CDL_ENTRY" in
        wasm-direct-controller-engine:|wasm-direct-controller-resident:) continue ;;
        wasm-direct-controller-resident:*) CDL_RESIDENT_ENTRY=$CDL_ENTRY ;;
        wasm-direct-controller:*) [ -z "$CDL_RESIDENT_ENTRY" ] || continue ;;
    esac
    case "$CDL_ENTRY" in
        ''|*'
'*) fail "Expected one Windows release per kind: $CDL_KIND" ;;
    esac
    CDL_URL=$(printf '%s' "$CDL_ENTRY" | sed -n 's/.*"url":"\([^"]*\)".*/\1/p')
    CDL_SHA256=$(printf '%s' "$CDL_ENTRY" | sed -n 's/.*"sha256":"\([^"]*\)".*/\1/p')
    CDL_FORMAT=$(printf '%s' "$CDL_ENTRY" | sed -n 's/.*"format":"\([^"]*\)".*/\1/p')
    CDL_FILENAME=${CDL_URL##*/}
    case "$CDL_FILENAME" in
        ''|.*|*[!a-zA-Z0-9._-]*) fail "Invalid artifact filename: $CDL_FILENAME" ;;
    esac
    case "$CDL_SHA256" in
        ''|*[!a-fA-F0-9]*) fail "Invalid artifact SHA-256: $CDL_KIND" ;;
    esac
    [ "${#CDL_SHA256}" = 64 ] || fail "Invalid artifact SHA-256: $CDL_KIND"
    case "$CDL_FORMAT" in
        binary) CDL_EXTENSION=.exe ;;
        library) CDL_EXTENSION=.dll ;;
        msi) CDL_EXTENSION=.msi ;;
        *) fail "Invalid artifact format: $CDL_FORMAT" ;;
    esac
    printf '%s  %s\n' "$CDL_SHA256" "$CDL_SOURCE/$CDL_FILENAME" \
        | sha256sum --check --status \
        || fail "Artifact SHA-256 differs: $CDL_KIND"
    mapped_file "$CDL_SOURCE/$CDL_FILENAME" "${CDL_KIND%-resident}$CDL_EXTENSION"
done
mapped_file "$CDL_DIRECTORY/../../LICENSE" LICENSE
CDL_CRT=$(CDPATH= cd -- "$CDL_CRT" && pwd -P)
for CDL_LIBRARY in vcruntime140.dll vcruntime140_1.dll msvcp140.dll; do
    [ -s "$CDL_CRT/$CDL_LIBRARY" ] || fail "Missing redistributable library: $CDL_LIBRARY"
done
for CDL_LIBRARY in "$CDL_CRT"/*.dll; do
    mapped_file "$CDL_LIBRARY" "$(basename -- "$CDL_LIBRARY")"
done
# 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치 과정이
# 일절 없어야 한다." The installer adds the TAP-Windows6 driver of the
# network of the account from tap/ and makes its interface through
# tapctl.exe, which runs on the redistributable libraries beside it.
CDL_TAP=$(CDPATH= cd -- "$CDL_TAP" && pwd -P)
for CDL_FILE in OemVista.inf tap0901.cat tap0901.sys; do
    [ -s "$CDL_TAP/$CDL_FILE" ] || fail "Missing TAP-Windows6 file: $CDL_FILE"
    mapped_file "$CDL_TAP/$CDL_FILE" "tap/$CDL_FILE"
done
[ -s "$CDL_TAP/tapctl.exe" ] || fail 'Missing TAP-Windows6 program: tapctl.exe'
mapped_file "$CDL_TAP/tapctl.exe" tapctl.exe
CDL_RUNTIME=$(CDPATH= cd -- "$CDL_RUNTIME" && pwd -P)
for CDL_PROGRAM in gst-launch-1.0.exe gst-inspect-1.0.exe; do
    [ -s "$CDL_RUNTIME/bin/$CDL_PROGRAM" ] || fail "Missing desktop runtime program: $CDL_PROGRAM"
done
[ -d "$CDL_RUNTIME/lib/gstreamer-1.0" ] || fail 'The desktop runtime plugin directory is required.'
[ -d "$CDL_RUNTIME/share/licenses" ] || fail 'The desktop runtime licenses directory is required.'
# 교시: "불필요한 기능은 전혀 담지 않고" The package holds the plugins of
# the elements of the capture pipeline alone (d3d11screencapturesrc, the caps
# filter, videoconvert, jpegenc, multipartmux, tcpclientsink): the first
# capture of a package scans the plugins it holds into the registry of
# GStreamer, 1.10 s for these six against 271.02 s for the 271 plugins of
# the runtime in DataPond-VM, and the capture owner waits 10 s for its
# pipeline.
CDL_PLUGINS='gstcoreelements.dll gstd3d11.dll gstjpeg.dll gstmultipart.dll gsttcp.dll gstvideoconvertscale.dll'
find "$CDL_RUNTIME" -type f -print |
    while IFS= read -r CDL_PATH; do
        CDL_RELATIVE=${CDL_PATH#"$CDL_RUNTIME"/}
        case "$CDL_RELATIVE" in
            bin/*.dll)
                [ ! -f "$CDL_CRT/${CDL_RELATIVE#bin/}" ] || continue
                ;;
            lib/gstreamer-1.0/*)
                case " $CDL_PLUGINS " in
                    *" ${CDL_RELATIVE#lib/gstreamer-1.0/} "*) ;;
                    *) continue ;;
                esac
                ;;
        esac
        mapped_file "$CDL_PATH" "VFS/ProgramFilesX64/gstreamer/1.0/msvc_$CDL_RUNTIME_ARCH/$CDL_RELATIVE"
    done
for CDL_LIBRARY in "$CDL_CRT"/*.dll; do
    mapped_file "$CDL_LIBRARY" "VFS/ProgramFilesX64/gstreamer/1.0/msvc_$CDL_RUNTIME_ARCH/bin/$(basename -- "$CDL_LIBRARY")"
done
# 교시: "프로그램 추가/제거에서 Data Pond App 아이콘 배경이 투명이 아니다.
# 모든 상황에서 아이콘 배경은 투명을 원칙으로 한다."
# Windows draws the logo on a system plate without the unplated
# target size assets and the resource index that names them.
CDL_RESOURCES=$CDL_STAGING/resources
mapped_resource() {
    mkdir -p "$(dirname -- "$CDL_RESOURCES/$2")"
    cp -f "$1" "$CDL_RESOURCES/$2"
    printf '"%s" "%s"\r\n' \
        "$(wslpath -w "$CDL_RESOURCES/$2")" "$2" >> "$CDL_MAPPING"
}
for CDL_LOGO in Logo44.png Logo50.png Logo150.png; do
    mapped_resource "$CDL_ASSETS/$CDL_LOGO" "Assets/$CDL_LOGO"
done
for CDL_SIZE in 16 20 24 30 32 36 40 48 60 64 72 80 96 256; do
    for CDL_FORM in '' _altform-unplated _altform-lightunplated; do
        mapped_resource "$CDL_ASSETS/Logo44.targetsize-$CDL_SIZE.png" \
            "Assets/Logo44.targetsize-$CDL_SIZE$CDL_FORM.png"
    done
done

xml_replacement() {
    printf '%s' "$1" | sed \
        -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' \
        -e 's/"/\&quot;/g' -e "s/'/\&apos;/g" -e 's/[\\&|]/\\&/g'
}
sed \
    -e "s|@IDENTITY@|$(xml_replacement "$CDL_IDENTITY")|g" \
    -e "s|@PUBLISHER@|$(xml_replacement "$CDL_PUBLISHER")|g" \
    -e "s|@PUBLISHER_NAME@|$(xml_replacement "$CDL_PUBLISHER_NAME")|g" \
    -e "s|@VERSION@|$(xml_replacement "$CDL_VERSION")|g" \
    -e "s|@ARCHITECTURE@|$CDL_PACKAGE_ARCH|g" \
    "$CDL_ASSETS/AppxManifest.xml" > "$CDL_STAGING/AppxManifest.xml"
printf '"%s" "%s"\r\n' \
    "$(wslpath -w "$CDL_STAGING/AppxManifest.xml")" AppxManifest.xml \
    >> "$CDL_MAPPING"
# 교시: "프로그램 추가/제거에서 Data Pond App 아이콘 배경이 투명이 아니다.
# 모든 상황에서 아이콘 배경은 투명을 원칙으로 한다."
CDL_MAKEPRI=$(dirname -- "$CDL_MAKEAPPX")/makepri.exe
[ -x "$CDL_MAKEPRI" ] || fail "MakePri does not exist: $CDL_MAKEPRI"
"$CDL_MAKEPRI" new /pr "$(wslpath -w "$CDL_RESOURCES")" \
    /cf "$(wslpath -w "$CDL_ASSETS/priconfig.xml")" \
    /mn "$(wslpath -w "$CDL_STAGING/AppxManifest.xml")" \
    /of "$(wslpath -w "$CDL_STAGING/resources.pri")" /o > "$CDL_LOG" 2>&1 \
    || fail "MakePri failed. See the private build log: $CDL_LOG"
printf '"%s" "%s"\r\n' \
    "$(wslpath -w "$CDL_STAGING/resources.pri")" resources.pri \
    >> "$CDL_MAPPING"

if "$CDL_MAKEAPPX" pack /f "$(wslpath -w "$CDL_MAPPING")" \
    /p "$(wslpath -w "$CDL_OUTPUT")" /o > "$CDL_LOG" 2>&1; then
    CDL_PACKAGE_SHA=$(sha256sum "$CDL_OUTPUT")
    CDL_PACKAGE_SHA=${CDL_PACKAGE_SHA%% *}
    # The package identity uses the Windows publisher ID encoding.
    CDL_PUBLISHER_ID=$(printf '%s' "$CDL_PUBLISHER" \
        | iconv -f UTF-8 -t UTF-16LE \
        | openssl dgst -sha256 -binary \
        | dd bs=8 count=1 2>/dev/null \
        | base32 \
        | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' '0123456789abcdefghjkmnpqrstvwxyz' \
        | tr -d '=\n')
    [ "${#CDL_PUBLISHER_ID}" = 13 ] || fail 'Cannot derive the Windows publisher ID.'
    CDL_FULL_NAME=${CDL_IDENTITY}_${CDL_VERSION}_${CDL_PACKAGE_ARCH}__${CDL_PUBLISHER_ID}
    CDL_METADATA=$(dirname -- "$CDL_OUTPUT")/$CDL_METADATA_NAME
    printf '{"fullName":"%s","url":"%s","sha256":"%s","allowUnsigned":true}\n' "$CDL_FULL_NAME" \
        "${CDL_ORIGIN%/}/downloads/$(basename -- "$CDL_OUTPUT")" "$CDL_PACKAGE_SHA" \
        > "$CDL_METADATA"
    # 교시: "서명은 추후 교시할 때까지 사용하지 않는다."
    # The package manager checks no signature of an unsigned package, so the
    # installer checks the package against this row of the manifest over TLS.
    CDL_ROW=$(printf '{"kind":"wasm-direct-installer","platform":"windows","arch":"%s","format":"msix","version":"%s","sha256":"%s","url":"%s"}' \
        "$CDL_ARCH" "$CDL_VERSION" "$CDL_PACKAGE_SHA" "${CDL_ORIGIN%/}/downloads/$(basename -- "$CDL_OUTPUT")")
    sed -i -e "/^{\"kind\":\"wasm-direct-installer\",\"platform\":\"windows\",\"arch\":\"$CDL_ARCH\",/d" \
        -e "1a $CDL_ROW," "$CDL_SOURCE/manifest.json"
    # 교시: "Windows 설치의 경우, Winget 으로 패키징하라."
    # 교시: "설치 패키지는 나도 친히 설치할 것이다."
    # Every Windows release carries its WinGet installer and manifest.
    CDL_INSTALLER=${CDL_OUTPUT%.msix}.exe
    sh "$CDL_DIRECTORY/package-winget.sh" \
        --bootstrap "$CDL_BOOTSTRAP" \
        --package "$CDL_OUTPUT" \
        --release "$CDL_METADATA" \
        --output "$CDL_INSTALLER" \
        --publisher "$CDL_PUBLISHER_NAME" \
        --origin "$CDL_ORIGIN"
    CDL_INSTALLER_SHA=$(sha256sum "$CDL_INSTALLER")
    CDL_INSTALLER_SHA=${CDL_INSTALLER_SHA%% *}
    # 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    # 무중단 배포하라." Each update keeps the installer of the release it
    # deploys, checked against this row of the manifest over TLS.
    CDL_ROW=$(printf '{"kind":"wasm-direct-installer","platform":"windows","arch":"%s","format":"exe","version":"%s","sha256":"%s","url":"%s"}' \
        "$CDL_ARCH" "$CDL_VERSION" "$CDL_INSTALLER_SHA" "${CDL_ORIGIN%/}/downloads/$(basename -- "$CDL_INSTALLER")")
    sed -i -e "1a $CDL_ROW," "$CDL_SOURCE/manifest.json"
    CDL_WINGET_SHA=$(sha256sum "${CDL_INSTALLER%.exe}.winget")
    CDL_WINGET_SHA=${CDL_WINGET_SHA%% *}
    CDL_CATALOG=$(dirname -- "$CDL_OUTPUT")/installers.tsv
    # Keep the catalog entries for the other published packages.
    CDL_CATALOG_TEMP=$(mktemp "${CDL_CATALOG}.XXXXXX")
    trap 'rm -f "$CDL_CATALOG_TEMP"' 0
    if [ -f "$CDL_CATALOG" ]; then
        CDL_TAB=$(printf '\t')
        CDL_KEY="windows${CDL_TAB}windows${CDL_TAB}11${CDL_TAB}${CDL_ARCH}${CDL_TAB}"
        while IFS= read -r CDL_LINE || [ -n "$CDL_LINE" ]; do
            case $CDL_LINE in
                "${CDL_KEY}msix" | "${CDL_KEY}msix${CDL_TAB}"* | \
                    "${CDL_KEY}exe" | "${CDL_KEY}exe${CDL_TAB}"* | \
                    "${CDL_KEY}winget" | "${CDL_KEY}winget${CDL_TAB}"*) ;;
                *) printf '%s\n' "$CDL_LINE" ;;
            esac
        done < "$CDL_CATALOG" > "$CDL_CATALOG_TEMP"
    fi
    printf 'windows\twindows\t11\t%s\tmsix\t%s\t%s\n' \
        "$CDL_ARCH" "$CDL_PACKAGE_SHA" "$(basename -- "$CDL_OUTPUT")" \
        >> "$CDL_CATALOG_TEMP"
    printf 'windows\twindows\t11\t%s\texe\t%s\t%s\n' \
        "$CDL_ARCH" "$CDL_INSTALLER_SHA" "$(basename -- "$CDL_INSTALLER")" \
        >> "$CDL_CATALOG_TEMP"
    printf 'windows\twindows\t11\t%s\twinget\t%s\t%s\n' \
        "$CDL_ARCH" "$CDL_WINGET_SHA" \
        "$(basename -- "${CDL_INSTALLER%.exe}.winget")" \
        >> "$CDL_CATALOG_TEMP"
    mv -f "$CDL_CATALOG_TEMP" "$CDL_CATALOG"
    trap - 0
    printf 'Prepared MSIX: %s\n' "$CDL_OUTPUT"
    printf 'Prepared package metadata: %s\n' "$CDL_METADATA"
    printf 'Prepared package catalog: %s\n' "$CDL_CATALOG"
else
    CDL_STATUS=$?
    printf 'MakeAppx failed (%s). See the private build log: %s\n' "$CDL_STATUS" "$CDL_LOG" >&2
    exit "$CDL_STATUS"
fi
