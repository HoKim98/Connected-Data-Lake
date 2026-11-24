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
    "$CDL_PAYLOAD/usr/lib/systemd/system" \
    "$CDL_PAYLOAD/usr/share/doc/wasm-direct-controller" "$CDL_OUT/downloads"
CDL_MANIFEST=$CDL_OUT/linux-drivers-$CDL_ARCH.json
CDL_DRIVERS=

###########################################################
#   Assemble Installed Files                              #
###########################################################

# 교시: "모든 작업에 파이썬을 절대로 사용할 수 없다. 완전 금기 행위다. 스크립트는 모두 본쉘로 하고"
# The driver catalog holds one JSON row per line, written by printf.
for CDL_KIND in wasm-direct-controller; do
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
# 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
# The tray item names the icon data-pond of the hicolor theme, the logo of
# the Windows tray at each size of that theme.
for CDL_SIZE in 16 24 32 48 64 96 256; do
    CDL_ICONS=$CDL_PAYLOAD/usr/share/icons/hicolor/${CDL_SIZE}x$CDL_SIZE/apps
    mkdir -p "$CDL_ICONS"
    install -m 644 "$CDL_DIRECTORY/../../deploy/controller/windows/msix/Logo44.targetsize-$CDL_SIZE.png" \
        "$CDL_ICONS/data-pond.png"
done
install -m 644 "$CDL_ASSETS/wasm-direct-controller.service" \
    "$CDL_PAYLOAD/usr/lib/systemd/system/wasm-direct-controller.service"
# 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
# The tray item of the one resident goes onto the session bus of each
# desktop user through this policy of dbus-daemon(1), which every session
# bus reads from session.d.
mkdir -p "$CDL_PAYLOAD/usr/share/dbus-1/session.d"
install -m 644 "$CDL_ASSETS/wasm-direct-controller.conf" \
    "$CDL_PAYLOAD/usr/share/dbus-1/session.d/wasm-direct-controller.conf"
# 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다."
# The block drive of an empty disk connects the NVMe host of the kernel
# through /dev/nvme-fabrics, the device of the module nvme-fabrics, which
# modules-load.d(5) loads at each boot through this one line.
mkdir -p "$CDL_PAYLOAD/usr/lib/modules-load.d"
printf 'nvme-fabrics\n' > "$CDL_PAYLOAD/usr/lib/modules-load.d/wasm-direct-controller.conf"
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

###########################################################
#   Build Distribution Package                            #
###########################################################

sh "$CDL_DIRECTORY/package-unix.sh" --payload "$CDL_PAYLOAD" \
    --env-file "$CDL_ENV_FILE" \
    --out "$CDL_OUT" --format "$CDL_FORMAT" \
    --distribution "$CDL_DISTRIBUTION" --release "$CDL_RELEASE" \
    --arch "$CDL_ARCH" --version "$CDL_VERSION" \
    --depends "$CDL_DEPENDENCIES" --apk-signing-key "$CDL_APK_KEY"
