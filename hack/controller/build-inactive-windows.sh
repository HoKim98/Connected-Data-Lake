#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

# 교시: "아무런 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는
# 아무것도 하지 않고 무한히 대기만 하는 상태가 된다."
CDL_COMPILER=
CDL_CACHE=
CDL_SDK=
CDL_STD=
CDL_CORE=
CDL_CLAP=
CDL_ICON=
CDL_OUTPUT=
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || exit 2
    case "$1" in
        --compiler) CDL_COMPILER=$2 ;;
        --cache) CDL_CACHE=$2 ;;
        --sdk) CDL_SDK=$2 ;;
        --std) CDL_STD=$2 ;;
        --core) CDL_CORE=$2 ;;
        --clap) CDL_CLAP=$2 ;;
        --icon) CDL_ICON=$2 ;;
        --output) CDL_OUTPUT=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done
[ -x "$CDL_COMPILER" ] && [ -d "$CDL_CACHE" ] \
    && [ -d "$CDL_SDK" ] && [ -s "$CDL_STD" ] \
    && [ -s "$CDL_CORE" ] && [ -s "$CDL_CLAP" ] \
    && [ -s "$CDL_ICON" ] && [ -n "$CDL_OUTPUT" ] || exit 2
mkdir -p "$CDL_OUTPUT"
CDL_OUTPUT=$(CDPATH= cd -- "$CDL_OUTPUT" && pwd)

# 교시: "wasm-direct-core 는 절대적인 성역으로 절대 수정할 수 없다."
# Link the controller entrypoint with the supplied compiled dependencies.
set --
for CDL_DEPENDENCY in \
    "$CDL_CACHE"/x86_64-pc-windows-msvc/release/build/*/*/out \
    "$CDL_CACHE"/release/build/*/*/out
do
    [ -d "$CDL_DEPENDENCY" ] || continue
    set -- "$@" -L "dependency=$CDL_DEPENDENCY"
done
cd "$CDL_DIRECTORY"
exec "$CDL_COMPILER" --crate-name wasm_direct_controller --edition 2024 \
    crates/wasm-direct-controller/src/main.rs --crate-type bin \
    --target x86_64-pc-windows-msvc --emit link \
    -C linker=/usr/bin/lld-link-21 -C prefer-dynamic=no \
    -C link-arg=/STACK:8388608 -C link-arg=/MANIFEST:EMBED \
    -C link-arg=/MANIFESTINPUT:crates/wasm-direct-controller/windows.manifest \
    -C "link-arg=$CDL_ICON" \
    --cfg tokio_unstable -Znext-solver=globally -Zembed-metadata=yes \
    --extern "std=$CDL_STD" --extern "clap=$CDL_CLAP" \
    --extern "wasm_direct_core=$CDL_CORE" \
    -L "native=$CDL_SDK/msvc/lib/x64" \
    -L "native=$CDL_SDK/sdk/Lib/10.0.26100.0/um/x64" \
    -L "native=$CDL_SDK/sdk/Lib/10.0.26100.0/ucrt/x64" \
    -A dead_code "$@" -o "$CDL_OUTPUT/wasm-direct-controller.exe"
