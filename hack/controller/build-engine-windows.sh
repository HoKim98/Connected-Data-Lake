#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

CDL_RESIDENT=
CDL_TARGET=
CDL_CARGO=cargo
CDL_READOBJ=llvm-readobj
CDL_DLLTOOL=llvm-dlltool
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || { printf 'Missing value: %s\n' "$1" >&2; exit 2; }
    case "$1" in
        --resident) CDL_RESIDENT=$2 ;;
        --target-dir) CDL_TARGET=$2 ;;
        --cargo) CDL_CARGO=$2 ;;
        --llvm-readobj) CDL_READOBJ=$2 ;;
        --llvm-dlltool) CDL_DLLTOOL=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done

[ -f "$CDL_RESIDENT" ] && [ -n "$CDL_TARGET" ] \
    || { printf 'Required: --resident EXE --target-dir PATH\n' >&2; exit 2; }
mkdir -p "$CDL_TARGET/controller-engine"
CDL_TARGET=$(CDPATH= cd -- "$CDL_TARGET" && pwd -P)
CDL_IMPORTS=$CDL_TARGET/controller-engine
{
    printf 'LIBRARY "wasm-direct-controller.exe"\nEXPORTS\n'
    "$CDL_READOBJ" --coff-exports "$CDL_RESIDENT" \
        | sed -n 's/^  Name: \(wasm-direct::.*\)$/"\1"/p'
} > "$CDL_IMPORTS/resident.def"
"$CDL_DLLTOOL" -m i386:x86-64 -d "$CDL_IMPORTS/resident.def" \
    -l "$CDL_IMPORTS/resident.lib"
# 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, 예외는 없다."
"$CDL_CARGO" rustc -Zbuild-std=std,panic_abort --release --locked \
    --target x86_64-pc-windows-msvc \
    --target-dir "$CDL_TARGET" -p wasm-direct-controller-engine --lib \
    --features \
    guest,lifecycle,filesystem,desktop,inventory,process,vpn,wasm-direct-core/ring \
    -- -C "link-arg=$CDL_IMPORTS/resident.lib"
