#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

CDL_SOURCE=
CDL_OUTPUT=
CDL_READOBJ=llvm-readobj
CDL_PACKAGED='|'
CDL_REQUIRED_PLUGINS='gstcoreelements.dll gstd3d11.dll gstmultipart.dll gsttcp.dll gstvideoconvertscale.dll gstvpx.dll gstvideoparsersbad.dll gstx264.dll'
CDL_OPTIONAL_PLUGINS='gstmediafoundation.dll gstnvcodec.dll gstqsv.dll gstamfcodec.dll gstwasapi2.dll gstaudioconvert.dll gstaudioresample.dll gstopus.dll'
case "${1:-}" in
    --required-plugins) printf '%s\n' "$CDL_REQUIRED_PLUGINS"; exit 0 ;;
    --plugins) printf '%s %s\n' "$CDL_REQUIRED_PLUGINS" "$CDL_OPTIONAL_PLUGINS"; exit 0 ;;
esac
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || { printf 'Missing value: %s\n' "$1" >&2; exit 2; }
    case "$1" in
        --source) CDL_SOURCE=$2 ;;
        --output) CDL_OUTPUT=$2 ;;
        --readobj) CDL_READOBJ=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done
[ -d "$CDL_SOURCE/bin" ] && [ -n "$CDL_OUTPUT" ] \
    || { printf 'Required: --source RUNTIME --output DIRECTORY\n' >&2; exit 2; }
CDL_SOURCE=$(CDPATH= cd -- "$CDL_SOURCE" && pwd -P)
mkdir -p "$CDL_OUTPUT"
CDL_OUTPUT=$(CDPATH= cd -- "$CDL_OUTPUT" && pwd -P)
[ "$CDL_SOURCE" != "$CDL_OUTPUT" ] \
    || { printf 'Use a separate output directory.\n' >&2; exit 2; }

# Follow the controller's plugin selection and each PE import recursively.
# Windows supplies its system DLLs; bundled imports stay with the runtime.
copy_runtime() {
    case "$CDL_PACKAGED" in
        *"|$1|"*) return 0 ;;
    esac
    CDL_PACKAGED=$CDL_PACKAGED$1'|'
    mkdir -p "$(dirname -- "$CDL_OUTPUT/$1")"
    cp -f "$CDL_SOURCE/$1" "$CDL_OUTPUT/$1"
    CDL_OBJECT=$("$CDL_READOBJ" --coff-imports "$CDL_SOURCE/$1")
    CDL_IMPORTS=$(printf '%s\n' "$CDL_OBJECT" \
        | sed -n 's/^  Name: \(.*\)$/\1/p')
    while IFS= read -r CDL_IMPORT; do
        if [ -f "$CDL_SOURCE/bin/$CDL_IMPORT" ]; then
            copy_runtime "bin/$CDL_IMPORT"
        fi
    done <<EOF
$CDL_IMPORTS
EOF
}

for CDL_PROGRAM in gst-launch-1.0.exe gst-inspect-1.0.exe; do
    copy_runtime "bin/$CDL_PROGRAM"
done
for CDL_PLUGIN in $CDL_REQUIRED_PLUGINS; do
    copy_runtime "lib/gstreamer-1.0/$CDL_PLUGIN"
done
for CDL_PLUGIN in $CDL_OPTIONAL_PLUGINS; do
    if [ -f "$CDL_SOURCE/lib/gstreamer-1.0/$CDL_PLUGIN" ]; then
        copy_runtime "lib/gstreamer-1.0/$CDL_PLUGIN"
    fi
done
for CDL_FILE in "$CDL_SOURCE"/libexec/gstreamer-1.0/*.exe; do
    [ -f "$CDL_FILE" ] || continue
    copy_runtime "${CDL_FILE#"$CDL_SOURCE"/}"
done
mkdir -p "$CDL_OUTPUT/share/licenses"
cp -Rf "$CDL_SOURCE/share/licenses/." "$CDL_OUTPUT/share/licenses/"
