#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

###########################################################
#   Check OS / Dist                                       #
###########################################################

if ! cat /etc/os-release | grep -Posq '^ID_LIKE=debian$'; then
    echo "Error: Only Debian/Ubuntu OS are supporeted"
    exit 1
fi

if which protoc >/dev/null &&
    which rustup >/dev/null; then
    exit 0
fi

_PROMPT=''
if [ "x$(id -u)" != 'x0' ]; then
    _PROMPT='sudo '
fi

###########################################################
#   Install Dependencies                                  #
###########################################################

${_PROMPT} apt-get update
${_PROMPT} apt-get install -y \
    cuda-toolkit-12-9 \
    jq \
    libopenblas-dev \
    numactl \
    protobuf-compiler \
    rustup \
    s3cmd

###########################################################
#   Install Rust                                          #
###########################################################

rustup default stable

###########################################################
#   Install Wasmtime (for testing)                        #
###########################################################

cargo install wasmtime-cli \
    --git "https://github.com/bytecodealliance/wasmtime.git" \
    --branch "main"
