#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -e -o pipefail

COMPILER="$1"
shift

if [ "${POLYASM_TARGET_BOOTSTRAP:-0}" = 1 ]; then
    exec "${COMPILER}" "$@" '--check-cfg=cfg(polyasm_target)'
fi

CRATE_NAME=
CRATE_TYPE_SET=false
CUSTOM=false
EMIT_LINK=false
EXECUTABLE=false
EXTRA_FILENAME=
POLYASM_OUTPUT_DIR=
PREVIOUS=
QUERY=false
RELEASE=false
SOURCE=

for ARGUMENT in "$@"; do
    case "${PREVIOUS}" in
        --crate-name) CRATE_NAME="${ARGUMENT}" ;;
        --crate-type)
            CRATE_TYPE_SET=true
            [ "${ARGUMENT}" = bin ] && EXECUTABLE=true
            ;;
        --emit)
            case ",${ARGUMENT}," in
                *,link,*) EMIT_LINK=true ;;
            esac
            ;;
        --out-dir) POLYASM_OUTPUT_DIR="${ARGUMENT}" ;;
        --print)
            [ "${ARGUMENT}" = file-names ] && QUERY=true
            ;;
        --target)
            [ "${ARGUMENT}" = polyasm-unknown-unknown ] && CUSTOM=true
            ;;
        -C)
            case "${ARGUMENT}" in
                extra-filename=*)
                    EXTRA_FILENAME="${ARGUMENT#extra-filename=}"
                    ;;
                strip=* | debug-assertions=off) RELEASE=true ;;
            esac
            ;;
    esac
    case "${ARGUMENT}" in
        --crate-type=*)
            CRATE_TYPE_SET=true
            [ "${ARGUMENT#--crate-type=}" = bin ] && EXECUTABLE=true
            ;;
        --emit=*)
            case ",${ARGUMENT#--emit=}," in
                *,link,*) EMIT_LINK=true ;;
            esac
            ;;
        --print=file-names) QUERY=true ;;
        --target=polyasm-unknown-unknown) CUSTOM=true ;;
        --test) EXECUTABLE=true ;;
        -Cextra-filename=*)
            EXTRA_FILENAME="${ARGUMENT#-Cextra-filename=}"
            ;;
        -Cstrip=* | -Cdebug-assertions=off) RELEASE=true ;;
        *.rs) SOURCE="${ARGUMENT}" ;;
    esac
    PREVIOUS="${ARGUMENT}"
done

if ! "${CRATE_TYPE_SET}"; then
    EXECUTABLE=true
fi

ARGUMENTS=()
MIR_ARGUMENTS=()
while [ "$#" -ne 0 ]; do
    case "$1" in
        --emit)
            ARGUMENTS+=("$1")
            shift
            ARGUMENTS+=("$1")
            ;;
        --emit=*)
            ARGUMENTS+=("$1")
            ;;
        --target)
            ARGUMENTS+=("$1")
            MIR_ARGUMENTS+=("$1")
            shift
            if [ "$1" = polyasm-unknown-unknown ]; then
                ARGUMENTS+=(wasm32-unknown-unknown)
                MIR_ARGUMENTS+=(wasm32-unknown-unknown)
            else
                ARGUMENTS+=("$1")
                MIR_ARGUMENTS+=("$1")
            fi
            ;;
        --target=polyasm-unknown-unknown)
            ARGUMENTS+=(--target=wasm32-unknown-unknown)
            MIR_ARGUMENTS+=(--target=wasm32-unknown-unknown)
            ;;
        *)
            ARGUMENTS+=("$1")
            MIR_ARGUMENTS+=("$1")
            ;;
    esac
    shift
done

ARGUMENTS+=('--check-cfg=cfg(polyasm_target)')
MIR_ARGUMENTS+=('--check-cfg=cfg(polyasm_target)')
if "${CUSTOM}"; then
    ARGUMENTS+=('--cfg=polyasm_target')
    MIR_ARGUMENTS+=('--cfg=polyasm_target')
fi

if "${CUSTOM}" && "${QUERY}"; then
    "${COMPILER}" "${ARGUMENTS[@]}" | sed 's/\.wasm$/.poly/'
    exit
fi

if "${CUSTOM}" && "${EXECUTABLE}" && "${EMIT_LINK}" \
    && [ -n "${CARGO_PRIMARY_PACKAGE:-}" ]; then
    if [ -z "${CRATE_NAME}" ] || [ -z "${POLYASM_OUTPUT_DIR}" ] \
        || [ -z "${SOURCE}" ]; then
        echo 'Error: incomplete Cargo rustc invocation for PolyASM' >&2
        exit 1
    fi
    SCRIPT_DIR="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
    TOOL="$("${SCRIPT_DIR}/bootstrap.sh")"
    OUTPUT="${POLYASM_OUTPUT_DIR}/${CRATE_NAME}${EXTRA_FILENAME}.poly"
    DEP_INFO="${POLYASM_OUTPUT_DIR}/${CRATE_NAME}${EXTRA_FILENAME}.d"
    MIR="${OUTPUT}.mir"
    POLYASM_PROFILE=debug
    "${RELEASE}" && POLYASM_PROFILE=release
    "${COMPILER}" "${MIR_ARGUMENTS[@]}" \
        "--emit=mir=${MIR},dep-info=${DEP_INFO}"
    exec "${TOOL}" cargo-compile \
        "${SOURCE}" "${MIR}" "${OUTPUT}" "${DEP_INFO}" \
        "${POLYASM_PROFILE}"
fi

exec "${COMPILER}" "${ARGUMENTS[@]}"
