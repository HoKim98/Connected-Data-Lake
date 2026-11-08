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

[ -x "$CDL_BIN" ] || fail 'A native macOS controller executable is required.'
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
mkdir -p "$CDL_ROOT/bin" "$CDL_ROOT/licenses"

###########################################################
#   Assemble Installed Files                              #
###########################################################

install -m 755 "$CDL_BIN" "$CDL_ROOT/bin/wasm-direct-controller"
install -m 600 "$CDL_CONFIG" "$CDL_ROOT/controller.json"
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
