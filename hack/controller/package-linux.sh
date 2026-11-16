#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# 교시: "설치는 winget, deb, yum 등 패키징 방식만 허용한다. 예외는 없다."

# Prohibit errors
set -eu
umask 022

###########################################################
#   Configure Linux Payload                               #
###########################################################

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

CDL_BIN=
CDL_CONFIG=
CDL_RUNTIME=
CDL_OUT=
CDL_VERSION=
CDL_ARCH=
CDL_DISTRIBUTION=ubuntu
CDL_RELEASE=26.04
CDL_FORMAT=deb
CDL_DEPENDENCIES_FILE=
CDL_APK_KEY=
CDL_ORIGIN=${WASM_DIRECT_RELEASE_ORIGIN:-}
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CDL_ENV_FILE=$CDL_DIRECTORY/../../.env
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || fail "Missing value: $1"
    case "$1" in
        --bin) CDL_BIN=$2 ;;
        --configuration) CDL_CONFIG=$2 ;;
        --runtime-root) CDL_RUNTIME=$2 ;;
        --out) CDL_OUT=$2 ;;
        --version) CDL_VERSION=$2 ;;
        --arch) CDL_ARCH=$2 ;;
        --distribution) CDL_DISTRIBUTION=$2 ;;
        --release) CDL_RELEASE=$2 ;;
        --format) CDL_FORMAT=$2 ;;
        --dependencies) CDL_DEPENDENCIES_FILE=$2 ;;
        --apk-signing-key) CDL_APK_KEY=$2 ;;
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

[ -d "$CDL_BIN" ] || fail 'A native binary directory is required.'
[ -s "$CDL_CONFIG" ] || fail 'A public configuration file is required.'
if [ -n "$CDL_RUNTIME" ]; then
    [ -d "$CDL_RUNTIME/opt/wasm-direct/lib" ] || fail 'The selected bundled runtime is missing.'
fi
[ -n "$CDL_OUT" ] || fail 'An output directory is required.'
case "$CDL_ARCH" in x86_64|aarch64) ;; *) fail 'Invalid Linux architecture.' ;; esac
case "$CDL_VERSION" in ''|.*|*[!a-zA-Z0-9.+-]*) fail 'Invalid package version.' ;; esac
CDL_ASSETS=$CDL_DIRECTORY/../../deploy/controller/linux
case "$CDL_DISTRIBUTION:$CDL_FORMAT" in
    ubuntu:deb|debian:deb|fedora:rpm|rhel:rpm|suse:rpm|opensuse:rpm|arch:pacman|alpine:apk) ;;
    *) fail 'Select the native package format for the Linux distribution.' ;;
esac
CDL_DEPENDENCIES_FILE=${CDL_DEPENDENCIES_FILE:-$CDL_ASSETS/$CDL_DISTRIBUTION.dependencies}
[ -s "$CDL_DEPENDENCIES_FILE" ] || fail 'Supply --dependencies with native runtime package names.'
CDL_DEPENDENCIES=$(cat "$CDL_DEPENDENCIES_FILE")
mkdir -p "$CDL_OUT"
CDL_OUT=$(CDPATH= cd -- "$CDL_OUT" && pwd)
CDL_PAYLOAD=$(mktemp -d "$CDL_OUT/.linux-payload.XXXXXX")
trap 'rm -rf "$CDL_PAYLOAD"' 0
trap 'exit 1' 1 2 3 15
mkdir -p "$CDL_PAYLOAD/opt/wasm-direct/bin" \
    "$CDL_PAYLOAD/opt/wasm-direct/licenses" \
    "$CDL_PAYLOAD/etc/wasm-direct" "$CDL_PAYLOAD/usr/lib/systemd/system" \
    "$CDL_PAYLOAD/usr/share/doc/wasm-direct-controller" "$CDL_OUT/downloads"
CDL_MANIFEST=$CDL_OUT/linux-drivers-$CDL_ARCH.json
CDL_DRIVERS=

###########################################################
#   Assemble Installed Files                              #
###########################################################

# 교시: "모든 작업에 파이썬을 절대로 사용할 수 없다. 완전 금기 행위다. 스크립트는 모두 본쉘로 하고"
# The driver catalog holds one JSON row per line, written by printf.
for CDL_KIND in wasm-direct-controller wasm-direct-controller-engine wasm-direct-fs-driver wasm-direct-nvme-driver; do
    [ -x "$CDL_BIN/$CDL_KIND" ] || fail "Missing native executable: $CDL_KIND"
    CDL_SHA256=$(sha256sum "$CDL_BIN/$CDL_KIND")
    CDL_SHA256=${CDL_SHA256%% *}
    CDL_FILE=$CDL_KIND-linux-$CDL_ARCH-$CDL_SHA256
    install -m 755 "$CDL_BIN/$CDL_KIND" "$CDL_PAYLOAD/opt/wasm-direct/bin/$CDL_KIND"
    install -m 644 "$CDL_BIN/$CDL_KIND" "$CDL_OUT/downloads/$CDL_FILE"
    CDL_ROW=$(printf '{"kind":"%s","platform":"linux","arch":"%s","version":"%s","url":"%s","sha256":"%s","format":"binary"}' \
        "$CDL_KIND" "$CDL_ARCH" "$CDL_VERSION" "${CDL_ORIGIN%/}/downloads/$CDL_FILE" "$CDL_SHA256")
    CDL_DRIVERS=${CDL_DRIVERS:+$CDL_DRIVERS,
}$CDL_ROW
done
printf '[\n%s\n]\n' "$CDL_DRIVERS" > "$CDL_MANIFEST"
# 교시: "kubectl 사용을 금한다. wasm-direct-tls 가 있는데 감히?"
# Native cluster access uses the controller's TLS/eDMA transport.
if [ -n "$CDL_RUNTIME" ]; then
    cp -a "$CDL_RUNTIME/opt/wasm-direct/lib" "$CDL_PAYLOAD/opt/wasm-direct/lib"
    cp -a "$CDL_RUNTIME/opt/wasm-direct/licenses/." "$CDL_PAYLOAD/opt/wasm-direct/licenses/"
fi
install -m 644 "$CDL_DIRECTORY/../../LICENSE" \
    "$CDL_PAYLOAD/usr/share/doc/wasm-direct-controller/copyright"
install -m 644 "$CDL_ASSETS/wasm-direct-controller.service" \
    "$CDL_PAYLOAD/usr/lib/systemd/system/wasm-direct-controller.service"
if [ "$CDL_FORMAT" = deb ]; then
    mkdir -p "$CDL_PAYLOAD/etc/init.d"
    install -m 755 "$CDL_DIRECTORY/debian/init" \
        "$CDL_PAYLOAD/etc/init.d/wasm-direct-controller"
fi
if [ "$CDL_FORMAT" = apk ]; then
    rm "$CDL_PAYLOAD/usr/lib/systemd/system/wasm-direct-controller.service"
    mkdir -p "$CDL_PAYLOAD/etc/init.d"
    install -m 755 "$CDL_DIRECTORY/alpine/init" "$CDL_PAYLOAD/etc/init.d/wasm-direct-controller"
fi
CDL_CONFIG_TARGET=$CDL_PAYLOAD/opt/wasm-direct/bin/configuration.json
if [ "$CDL_FORMAT" = apk ]; then
    CDL_CONFIG_TARGET=$CDL_PAYLOAD/etc/wasm-direct/controller.json
fi
# 교시: "최대 로그 파일 수인 5개 등 일체 설정값은 JSON 단일 파일에서
# 수정가능하고, 다음 컨트롤러 시작 시 반영된다."
# The public configuration object, compact or one member per line, gains
# the installation fields and the driver rows.
CDL_PUBLIC=$(sed -e 's/^[[:space:]]*//' -e 's/^\("[^"]*"\): /\1:/' "$CDL_CONFIG" \
    | tr -d '\r\n' | sed -e 's/[[:space:]]*}[[:space:]]*$//')
case "$CDL_PUBLIC" in
    '{"'*) ;;
    *) fail 'The public configuration must be one JSON object.' ;;
esac
printf '%s,"dataRoot":"%s","controllerInstallation":{"name":"%s","state":"%s","bin":"%s","subsystems":[%s]},"drivers":[%s]}\n' \
    "$CDL_PUBLIC" /var/lib/wasm-direct-controller/data wasm-direct-controller \
    /var/lib/wasm-direct-controller /opt/wasm-direct/bin \
    '"accounts","lifecycle","inventory","filesystem","desktop","vpn","relay"' \
    "$(printf '%s' "$CDL_DRIVERS" | tr -d '\n')" > "$CDL_CONFIG_TARGET"
CDL_CONFIG_SIZE=$(wc -c < "$CDL_CONFIG_TARGET")
[ "$CDL_CONFIG_SIZE" -le 4096 ] || fail 'The installed configuration exceeds 4 KiB.'

###########################################################
#   Build Distribution Package                            #
###########################################################

sh "$CDL_DIRECTORY/package-unix.sh" --payload "$CDL_PAYLOAD" \
    --env-file "$CDL_ENV_FILE" \
    --out "$CDL_OUT" --format "$CDL_FORMAT" \
    --distribution "$CDL_DISTRIBUTION" --release "$CDL_RELEASE" \
    --arch "$CDL_ARCH" --version "$CDL_VERSION" \
    --depends "$CDL_DEPENDENCIES" --apk-signing-key "$CDL_APK_KEY"
