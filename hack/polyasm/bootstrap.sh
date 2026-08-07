#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -e -o pipefail

SCRIPT_DIR="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
REPO_ROOT="$(realpath "${SCRIPT_DIR}/../..")"
TARGET_DIR="${REPO_ROOT}/target/polyasm-toolchain"
TOOL="${TARGET_DIR}/debug/polyasm-target"

POLYASM_TARGET_BOOTSTRAP=1 "${CARGO:-cargo}" build --quiet --locked \
    --manifest-path "${REPO_ROOT}/Cargo.toml" \
    --target-dir "${TARGET_DIR}" \
    --package 'polyasm-cli' \
    --bin 'polyasm-target' \
    --no-default-features \
    --features 'hosted'

printf '%s\n' "${TOOL}"
