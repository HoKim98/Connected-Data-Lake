#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail

###########################################################
#   Check OS / Dist                                       #
###########################################################

if ! grep -Posq '^ID_LIKE=debian$' /etc/os-release; then
    echo 'Error: the installer runs on Debian and Ubuntu' >&2
    exit 1
fi

if which protoc >/dev/null &&
    which rustup >/dev/null; then
    exit 0
fi

_PROMPT=''
if [ "x$(id -u)" != 'x0' ] && which sudo >/dev/null; then
    _PROMPT='sudo '
fi

###########################################################
#   Install Dependencies                                  #
###########################################################

${_PROMPT} apt-get update
${_PROMPT} apt-get install -y \
    build-essential \
    ccache \
    cmake \
    cpu-checker \
    cuda-toolkit-12-9 \
    jq \
    libclang-dev \
    libges-1.0-dev \
    libgstreamer-plugins-base1.0-dev \
    libgstreamer1.0-dev \
    libgstrtspserver-1.0-dev \
    libopenblas-dev \
    libsasl2-dev \
    libssl-dev \
    libz-dev \
    libzstd-dev \
    numactl \
    nvme-cli \
    ovmf \
    protobuf-compiler \
    "qemu-efi-*" \
    qemu-system \
    qemu-utils \
    rustup \
    s3cmd

###########################################################
#   Install Rust                                          #
###########################################################

rustup default stable

###########################################################
#   Install Wasmtime (wasm32-wasip2 runner)               #
###########################################################

cargo install wasmtime-cli \
    --git "https://github.com/bytecodealliance/wasmtime.git" \
    --branch "main"
