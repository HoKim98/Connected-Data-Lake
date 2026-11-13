#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# 교시: "맥OS 의 경우 brew cask 를 사용한다."

# Prohibit errors
set -eu
umask 022

###########################################################
#   Configure macOS Payload                               #
###########################################################

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

CDL_BIN=
CDL_CONFIG=
CDL_RUNTIME=
CDL_GSTREAMER_RUNTIME=
CDL_OUT=
CDL_VERSION=
CDL_ARCH=
CDL_RELEASE=
CDL_ORIGIN=${WASM_DIRECT_RELEASE_ORIGIN:-}
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CDL_ENV_FILE=$CDL_DIRECTORY/../../.env
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || fail "Missing value: $1"
    case "$1" in
        --bin) CDL_BIN=$2 ;;
        --configuration) CDL_CONFIG=$2 ;;
        --runtime-root) CDL_RUNTIME=$2 ;;
        --gstreamer-runtime) CDL_GSTREAMER_RUNTIME=$2 ;;
        --out) CDL_OUT=$2 ;;
        --version) CDL_VERSION=$2 ;;
        --arch) CDL_ARCH=$2 ;;
        --release) CDL_RELEASE=$2 ;;
        --env-file) CDL_ENV_FILE=$2 ;;
        *) fail "Unknown argument: $1" ;;
    esac
    shift 2
done

if [ -f "$CDL_ENV_FILE" ]; then
    CDL_ENV_FILE=$(CDPATH= cd -- "$(dirname -- "$CDL_ENV_FILE")" && pwd)/$(basename -- "$CDL_ENV_FILE")
    . "$CDL_ENV_FILE"
fi
CDL_ORIGIN=${CDL_ORIGIN:-${WASM_DIRECT_RELEASE_ORIGIN:-}}
case "$CDL_ORIGIN" in
    https://*) ;;
    *) fail 'WASM_DIRECT_RELEASE_ORIGIN must be an HTTPS origin in the environment or .env.' ;;
esac
# 교시: "사용자 입장에선 컨트롤러 설치 때 자동 업데이트에 동의한 것으로 간주하여,
# 사용자 입장에서 그 어떠한 창도 띄우지 않아야 한다."
CDL_IDENTIFIER=${WASM_DIRECT_MACOS_IDENTIFIER:-}
CDL_SIGNING_IDENTITY=${WASM_DIRECT_MACOS_SIGNING_IDENTITY:-}
CDL_SIGNING_KEYCHAIN=${WASM_DIRECT_MACOS_SIGNING_KEYCHAIN:-}
[ -n "$CDL_IDENTIFIER" ] || fail 'WASM_DIRECT_MACOS_IDENTIFIER must name the macOS bundle identifier in the environment or .env.'
[ -n "$CDL_SIGNING_IDENTITY" ] || fail 'WASM_DIRECT_MACOS_SIGNING_IDENTITY must name the macOS code signing identity in the environment or .env.'
[ -s "$CDL_SIGNING_KEYCHAIN" ] || fail 'WASM_DIRECT_MACOS_SIGNING_KEYCHAIN must name the keychain of the macOS code signing identity in the environment or .env.'
security unlock-keychain -p "${WASM_DIRECT_MACOS_SIGNING_PASSWORD:-}" "$CDL_SIGNING_KEYCHAIN"

[ -d "$CDL_BIN" ] || fail 'A native macOS binary directory is required.'
[ -s "$CDL_CONFIG" ] || fail 'A public macOS configuration file is required.'
[ -s "$CDL_GSTREAMER_RUNTIME" ] || fail 'The complete official GStreamer runtime package is required.'
[ -n "$CDL_OUT" ] || fail 'An output directory is required.'
case "$CDL_ARCH" in x86_64|aarch64) ;; *) fail 'Invalid macOS architecture.' ;; esac
for CDL_COMPONENT in "$CDL_VERSION" "$CDL_RELEASE"; do
    case "$CDL_COMPONENT" in
        ''|.*|*[!a-zA-Z0-9.+-]*) fail 'Invalid macOS package version or release.' ;;
    esac
done
mkdir -p "$CDL_OUT"
CDL_OUT=$(CDPATH= cd -- "$CDL_OUT" && pwd)
CDL_PAYLOAD=$(mktemp -d "$CDL_OUT/.macos-payload.XXXXXX")
trap 'rm -rf "$CDL_PAYLOAD"' 0
trap 'exit 1' 1 2 3 15
CDL_ROOT="$CDL_PAYLOAD/Library/Application Support/Data Pond"
mkdir -p "$CDL_ROOT/bin" "$CDL_ROOT/licenses" "$CDL_OUT/downloads"
CDL_MANIFEST=$CDL_OUT/macos-drivers-$CDL_ARCH.json
printf '[]\n' > "$CDL_MANIFEST"

###########################################################
#   Assemble Installed Files                              #
###########################################################

for CDL_KIND in wasm-direct-controller wasm-direct-controller-engine wasm-direct-fs-driver wasm-direct-nvme-driver; do
    [ -x "$CDL_BIN/$CDL_KIND" ] || fail "Missing native executable: $CDL_KIND"
    # One signing identity gives every released binary one designated
    # requirement, so the macOS privacy grants follow each rollout.
    codesign --force --keychain "$CDL_SIGNING_KEYCHAIN" --sign "$CDL_SIGNING_IDENTITY" \
        --identifier "$CDL_IDENTIFIER" "$CDL_BIN/$CDL_KIND"
    CDL_SHA256=$(openssl dgst -sha256 -r "$CDL_BIN/$CDL_KIND")
    CDL_SHA256=${CDL_SHA256%% *}
    CDL_FILE=$CDL_KIND-macos-$CDL_ARCH-$CDL_SHA256
    install -m 755 "$CDL_BIN/$CDL_KIND" "$CDL_ROOT/bin/$CDL_KIND"
    install -m 644 "$CDL_BIN/$CDL_KIND" "$CDL_OUT/downloads/$CDL_FILE"
    jq --arg kind "$CDL_KIND" --arg arch "$CDL_ARCH" \
        --arg version "$CDL_VERSION" --arg sha256 "$CDL_SHA256" \
        --arg url "${CDL_ORIGIN%/}/downloads/$CDL_FILE" \
        '. + [{kind: $kind, platform: "macos", arch: $arch, version: $version,
               url: $url, sha256: $sha256, format: "binary"}]' \
        "$CDL_MANIFEST" > "$CDL_MANIFEST.next"
    mv "$CDL_MANIFEST.next" "$CDL_MANIFEST"
done
# 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
# 제공하는 것에 동의한 것이다."
# The installer gives this certificate code signing trust, so the macOS
# privacy grants bind to the designated requirement of every release.
security find-certificate -a -Z -p "$CDL_SIGNING_KEYCHAIN" |
    sed -n "/^SHA-1 hash: $CDL_SIGNING_IDENTITY\$/,/^-----END CERTIFICATE-----\$/{/^SHA-1 hash: /d;p;}" \
    > "$CDL_ROOT/bin/code-signing.pem"
[ -s "$CDL_ROOT/bin/code-signing.pem" ] || fail "WASM_DIRECT_MACOS_SIGNING_IDENTITY must name the SHA-1 hash of the code signing certificate."
# 교시: "최대 로그 파일 수인 5개 등 일체 설정값은 JSON 단일 파일에서
# 수정가능하고, 다음 컨트롤러 시작 시 반영된다."
jq -c --slurpfile drivers "$CDL_MANIFEST" \
    '{consoleOrigin, issuer, clientId, controllerUrl, releaseManifest,
      updateIntervalSeconds, logging, vpn,
      dataRoot: "/Library/Application Support/Data Pond/data",
      controllerInstallation: {
        name: "wasm-direct-controller", state: "/Library/Application Support/Data Pond",
        bin: "/Library/Application Support/Data Pond/bin",
        subsystems: ["accounts", "lifecycle", "inventory", "filesystem", "desktop", "vpn", "relay"]
      }, drivers: $drivers[0]} | with_entries(select(.value != null))' \
    "$CDL_CONFIG" > "$CDL_ROOT/controller.json"
chmod 600 "$CDL_ROOT/controller.json"
install -m 644 "$CDL_DIRECTORY/../../LICENSE" "$CDL_ROOT/licenses/LICENSE"
if [ -n "$CDL_RUNTIME" ]; then
    [ -d "$CDL_RUNTIME/lib" ] || fail 'The selected native library directory is missing.'
    cp -a "$CDL_RUNTIME/lib" "$CDL_ROOT/lib"
    if [ -d "$CDL_RUNTIME/licenses" ]; then
        cp -a "$CDL_RUNTIME/licenses/." "$CDL_ROOT/licenses/"
    fi
fi

###########################################################
#   Build Native Package and Cask                         #
###########################################################

sh "$CDL_DIRECTORY/package-unix.sh" --payload "$CDL_PAYLOAD" \
    --env-file "$CDL_ENV_FILE" --out "$CDL_OUT" --format pkg \
    --distribution macos --release "$CDL_RELEASE" --arch "$CDL_ARCH" \
    --version "$CDL_VERSION" \
    --gstreamer-runtime "$CDL_GSTREAMER_RUNTIME" \
    --executable 'Library/Application Support/Data Pond/bin/wasm-direct-controller'
