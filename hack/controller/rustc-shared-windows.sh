#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu

# 교시: "wasm-direct-core 는 절대로 수정하지 마라."
# Build shared artifacts from the same read-only source and Cargo metadata.
CDL_RUSTC=$1
shift
CDL_CRATE=
CDL_TARGET=
CDL_PREVIOUS=
for CDL_ARGUMENT do
    case "$CDL_PREVIOUS" in
        --crate-name) CDL_CRATE=$CDL_ARGUMENT ;;
        --target) CDL_TARGET=$CDL_ARGUMENT ;;
    esac
    CDL_PREVIOUS=$CDL_ARGUMENT
done
case "$CDL_TARGET" in
    x86_64-pc-windows-msvc|aarch64-pc-windows-msvc) ;;
    *) exec "$CDL_RUSTC" "$@" ;;
esac

CDL_COUNT=$#
CDL_PREVIOUS=
while [ "$CDL_COUNT" -gt 0 ]; do
    CDL_ARGUMENT=$1
    shift
    CDL_COUNT=$((CDL_COUNT - 1))
    case "$CDL_PREVIOUS:$CDL_CRATE" in
        --crate-type:std|--crate-type:wasm_direct_core)
            CDL_ARGUMENT=rlib,dylib ;;
    esac
    if [ "$CDL_PREVIOUS" = --extern ]; then
        case "$CDL_ARGUMENT" in
            *.rmeta)
                CDL_ARTIFACT=${CDL_ARGUMENT%.rmeta}.rlib
                if [ -f "${CDL_ARTIFACT#*=}" ]; then
                    CDL_ARGUMENT=$CDL_ARTIFACT
                fi ;;
        esac
        case "$CDL_ARGUMENT" in
            std=*.rlib|wasm_direct_core=*.rlib)
                CDL_EXTERN=${CDL_ARGUMENT%%=*}
                CDL_PATH=${CDL_ARGUMENT#*=}
                CDL_DIRECTORY=${CDL_PATH%/*}
                CDL_FILE=${CDL_PATH##*/}
                CDL_FILE=${CDL_FILE#lib}
                CDL_PATH=$CDL_DIRECTORY/${CDL_FILE%.rlib}.dll
                [ -f "$CDL_PATH" ] || {
                    printf 'Missing shared runtime artifact: %s\n' "$CDL_PATH" >&2
                    exit 2
                }
                CDL_ARGUMENT=$CDL_EXTERN=$CDL_PATH ;;
        esac
    fi
    CDL_PREVIOUS=$CDL_ARGUMENT
    set -- "$@" "$CDL_ARGUMENT"
done

# 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
# 예외는 없다." Both native modules import one installed runtime instance.
exec "$CDL_RUSTC" "$@" -Cprefer-dynamic -Zembed-metadata=yes
