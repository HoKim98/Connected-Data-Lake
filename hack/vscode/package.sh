#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

CDL_NATIVE=
CDL_OUTPUT=
CDL_STAGING=
CDL_TARGET=
CDL_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || { printf 'Missing argument value\n' >&2; exit 2; }
    case "$1" in
        --native) CDL_NATIVE=$2 ;;
        --output) CDL_OUTPUT=$2 ;;
        --staging) CDL_STAGING=$2 ;;
        --target) CDL_TARGET=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done
[ -f "$CDL_NATIVE" ] \
    && [ -n "$CDL_OUTPUT" ] && [ -n "$CDL_STAGING" ] && [ -n "$CDL_TARGET" ] \
    || { printf 'Required: --native LIBRARY --target PLATFORM --output VSIX --staging PATH\n' >&2; exit 2; }
case "$CDL_TARGET" in
    win32-x64|win32-arm64|linux-x64|linux-arm64|darwin-x64|darwin-arm64) ;;
    *) printf 'Unknown VS Code target platform: %s\n' "$CDL_TARGET" >&2; exit 2 ;;
esac
[ ! -e "$CDL_STAGING" ] \
    || { printf 'Staging path already exists\n' >&2; exit 2; }
mkdir -p "$CDL_STAGING/extension/assets" "$(dirname -- "$CDL_OUTPUT")"
CDL_SOURCE=$CDL_ROOT/crates/wasm-direct-vscode
CDL_VERSION=$(sed -n 's/^  "version": *"\([^"]*\)".*/\1/p' "$CDL_SOURCE/package.json")
CDL_ENGINE=$(sed -n 's/^  "engines": *{ *"vscode": *"\([^"]*\)".*/\1/p' "$CDL_SOURCE/package.json")
[ -n "$CDL_VERSION" ] && [ -n "$CDL_ENGINE" ] \
    || { printf 'Missing version or engines.vscode in package.json\n' >&2; exit 2; }
CDL_OUTPUT=$(CDPATH= cd -- "$(dirname -- "$CDL_OUTPUT")" && pwd)/$(basename -- "$CDL_OUTPUT")
cp "$CDL_NATIVE" "$CDL_STAGING/extension/data-pond.node"
cp "$CDL_SOURCE/package.json" "$CDL_SOURCE/extension.js" "$CDL_SOURCE/README.md" "$CDL_STAGING/extension/"
cp "$CDL_ROOT/LICENSE" "$CDL_STAGING/extension/LICENSE"
cp "$CDL_SOURCE/assets/"* "$CDL_STAGING/extension/assets/"
cp "$CDL_SOURCE/content-types.xml" "$CDL_STAGING/[Content_Types].xml"
sed -e "s/@VERSION@/$CDL_VERSION/g" -e "s/@ENGINE@/$CDL_ENGINE/g" \
    -e "s/@TARGET@/$CDL_TARGET/g" \
    "$CDL_SOURCE/extension.vsixmanifest" > "$CDL_STAGING/extension.vsixmanifest"
chmod -R u=rwX,go=rX "$CDL_STAGING"
(
    cd -- "$CDL_STAGING"
    zip -q -r "$CDL_OUTPUT" extension extension.vsixmanifest '[Content_Types].xml'
)
chmod 0644 "$CDL_OUTPUT"
printf '%s\n' "$CDL_OUTPUT"
