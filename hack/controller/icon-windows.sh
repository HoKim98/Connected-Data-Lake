#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

CDL_OUTPUT=
CDL_RC=llvm-rc
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || { printf 'Missing value: %s\n' "$1" >&2; exit 2; }
    case "$1" in
        --output) CDL_OUTPUT=$2 ;;
        --llvm-rc) CDL_RC=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done
[ -n "$CDL_OUTPUT" ] || { printf 'Required: --output PATH\n' >&2; exit 2; }
mkdir -p "$CDL_OUTPUT"
CDL_OUTPUT=$(CDPATH= cd -- "$CDL_OUTPUT" && pwd -P)
CDL_ASSETS=$CDL_DIRECTORY/../../deploy/controller/windows/msix
CDL_SIZES='16 20 24 30 32 36 40 48 60 64 72 80 96 256'

# 교시: "Data Pond 이미지 배경은 투명이어야 한다. 컨트롤러 단축 아이콘도,
# 컨트롤러 아이콘도, 앱 아이콘도, 기타 모든 종류의 아이콘은 투명이어야 한다."
# ICO entries retain the package PNG bytes, including their alpha channels.
byte() {
    printf '%b' "\\$(printf '%03o' "$1")"
}
word() {
    byte "$(( $1 & 255 ))"
    byte "$(( ($1 >> 8) & 255 ))"
}
dword() {
    word "$(( $1 & 65535 ))"
    word "$(( ($1 >> 16) & 65535 ))"
}
{
    word 0
    word 1
    word 14
    CDL_OFFSET=$((6 + 14 * 16))
    for CDL_SIZE in $CDL_SIZES; do
        CDL_LENGTH=$(wc -c < "$CDL_ASSETS/Logo44.targetsize-$CDL_SIZE.png")
        byte "$((CDL_SIZE % 256))"
        byte "$((CDL_SIZE % 256))"
        word 0
        word 1
        word 32
        dword "$CDL_LENGTH"
        dword "$CDL_OFFSET"
        CDL_OFFSET=$((CDL_OFFSET + CDL_LENGTH))
    done
    for CDL_SIZE in $CDL_SIZES; do
        cat "$CDL_ASSETS/Logo44.targetsize-$CDL_SIZE.png"
    done
} > "$CDL_OUTPUT/data-pond.ico"
printf '1 ICON "data-pond.ico"\n' > "$CDL_OUTPUT/data-pond.rc"
cd "$CDL_OUTPUT"
"$CDL_RC" /fo data-pond.res data-pond.rc
printf '%s\n' "$CDL_OUTPUT/data-pond.res"
