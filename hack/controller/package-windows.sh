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

[ -n "$CDL_SOURCE" ] && [ -n "$CDL_STAGING" ] && [ -n "$CDL_OUTPUT" ] \
    && [ -n "$CDL_MAKEAPPX" ] && [ -n "$CDL_RUNTIME" ] \
    && [ -n "$CDL_CRT" ] && [ -n "$CDL_IDENTITY" ] \
    && [ -n "$CDL_PUBLISHER" ] && [ -n "$CDL_PUBLISHER_NAME" ] \
    && [ -n "$CDL_VERSION" ] \
    || fail 'Required: --source --runtime --crt --staging --output --makeappx --version and WASM_DIRECT_MSIX_IDENTITY, WASM_DIRECT_MSIX_PUBLISHER, WASM_DIRECT_MSIX_PUBLISHER_DISPLAY_NAME in the environment or .env'
case "$CDL_ARCH" in
    x86_64) CDL_PACKAGE_ARCH=x64 ;;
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

jq -e 'type == "object"' "$CDL_SOURCE/configuration.json" >/dev/null
[ "$(wc -c < "$CDL_SOURCE/configuration.json")" -le 4096 ] \
    || fail 'Controller configuration exceeds 4 KiB.'
mapped_file "$CDL_SOURCE/configuration.json" configuration.json
mapped_file "$CDL_SOURCE/manifest.json" manifest.json
for CDL_KIND in \
    wasm-direct-controller wasm-direct-controller-engine wasm-direct-modec-host \
    wasm-direct-fs-driver wasm-direct-nvme-driver wireguard winfsp winspd
do
    CDL_ENTRY=$(jq -er --arg kind "$CDL_KIND" --arg arch "$CDL_ARCH" \
        '[.[] | select(.kind == $kind and .platform == "windows" and .arch == $arch)]
        | if length == 1 then .[0] | [.url, .sha256, .format] | @tsv
          else error("Expected one Windows release per kind") end' \
        "$CDL_SOURCE/manifest.json")
    IFS="$(printf '\t')" read -r CDL_URL CDL_SHA256 CDL_FORMAT <<EOF
$CDL_ENTRY
EOF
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
        dll) CDL_EXTENSION=.dll ;;
        msi) CDL_EXTENSION=.msi ;;
        *) fail "Invalid artifact format: $CDL_FORMAT" ;;
    esac
    printf '%s  %s\n' "$CDL_SHA256" "$CDL_SOURCE/$CDL_FILENAME" \
        | sha256sum --check --status \
        || fail "Artifact SHA-256 differs: $CDL_KIND"
    mapped_file "$CDL_SOURCE/$CDL_FILENAME" "$CDL_KIND$CDL_EXTENSION"
done
mapped_file "$CDL_DIRECTORY/../../LICENSE" LICENSE
CDL_CRT=$(CDPATH= cd -- "$CDL_CRT" && pwd -P)
for CDL_LIBRARY in vcruntime140.dll vcruntime140_1.dll msvcp140.dll; do
    [ -s "$CDL_CRT/$CDL_LIBRARY" ] || fail "Missing redistributable library: $CDL_LIBRARY"
done
for CDL_LIBRARY in "$CDL_CRT"/*.dll; do
    mapped_file "$CDL_LIBRARY" "$(basename -- "$CDL_LIBRARY")"
done
CDL_RUNTIME=$(CDPATH= cd -- "$CDL_RUNTIME" && pwd -P)
for CDL_PROGRAM in gst-launch-1.0.exe gst-inspect-1.0.exe; do
    [ -s "$CDL_RUNTIME/bin/$CDL_PROGRAM" ] || fail "Missing desktop runtime program: $CDL_PROGRAM"
done
[ -d "$CDL_RUNTIME/lib/gstreamer-1.0" ] || fail 'The desktop runtime plugin directory is required.'
[ -d "$CDL_RUNTIME/share/licenses" ] || fail 'The desktop runtime licenses directory is required.'
find "$CDL_RUNTIME" -type f -print |
    while IFS= read -r CDL_PATH; do
        CDL_RELATIVE=${CDL_PATH#"$CDL_RUNTIME"/}
        case "$CDL_RELATIVE" in
            bin/*.dll)
                [ ! -f "$CDL_CRT/${CDL_RELATIVE#bin/}" ] || continue
                ;;
        esac
        mapped_file "$CDL_PATH" "VFS/ProgramFilesX64/gstreamer/1.0/msvc_x86_64/$CDL_RELATIVE"
    done
for CDL_LIBRARY in "$CDL_CRT"/*.dll; do
    mapped_file "$CDL_LIBRARY" "VFS/ProgramFilesX64/gstreamer/1.0/msvc_x86_64/bin/$(basename -- "$CDL_LIBRARY")"
done
for CDL_LOGO in Logo44.png Logo50.png Logo150.png; do
    mapped_file "$CDL_ASSETS/$CDL_LOGO" "Assets/$CDL_LOGO"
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

if "$CDL_MAKEAPPX" pack /f "$(wslpath -w "$CDL_MAPPING")" \
    /p "$(wslpath -w "$CDL_OUTPUT")" /o > "$CDL_LOG" 2>&1; then
    CDL_PACKAGE_SHA=$(sha256sum "$CDL_OUTPUT")
    CDL_PACKAGE_SHA=${CDL_PACKAGE_SHA%% *}
    CDL_CATALOG=$(dirname -- "$CDL_OUTPUT")/installers.tsv
    CDL_WINGET=${CDL_OUTPUT%.msix}.winget
    yaml_replacement() {
        printf '%s' "$1" | jq -Rs . | sed -e 's/[\\&|]/\\&/g'
    }
    sed \
        -e "s|@VERSION@|$(yaml_replacement "$CDL_VERSION")|g" \
        -e "s|@PUBLISHER@|$(yaml_replacement "$CDL_PUBLISHER_NAME")|g" \
        -e "s|@ARCHITECTURE@|$CDL_PACKAGE_ARCH|g" \
        -e "s|@URL@|$(yaml_replacement "${CDL_ORIGIN%/}/downloads/$(basename -- "$CDL_OUTPUT")")|g" \
        -e "s|@SHA256@|$CDL_PACKAGE_SHA|g" \
        "$CDL_ASSETS/../winget.yaml" > "$CDL_WINGET"
    CDL_WINGET_SHA=$(sha256sum "$CDL_WINGET")
    CDL_WINGET_SHA=${CDL_WINGET_SHA%% *}
    printf 'windows\twindows\t11\t%s\tmsix\t%s\t%s\n' \
        "$CDL_ARCH" "$CDL_PACKAGE_SHA" "$(basename -- "$CDL_OUTPUT")" \
        > "$CDL_CATALOG"
    printf 'windows\twindows\t11\t%s\twinget\t%s\t%s\n' \
        "$CDL_ARCH" "$CDL_WINGET_SHA" "$(basename -- "$CDL_WINGET")" \
        >> "$CDL_CATALOG"
    printf 'Prepared MSIX: %s\n' "$CDL_OUTPUT"
    printf 'Prepared WinGet manifest: %s\n' "$CDL_WINGET"
    printf 'Prepared package catalog: %s\n' "$CDL_CATALOG"
else
    CDL_STATUS=$?
    printf 'MakeAppx failed (%s). See the private build log: %s\n' "$CDL_STATUS" "$CDL_LOG" >&2
    exit "$CDL_STATUS"
fi
