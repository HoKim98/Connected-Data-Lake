#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

###########################################################
#   Build a LLVM complier                                 #
###########################################################

cmake -G Ninja -S './3rd/wasi-sdk' \
    -B 'build/wasi-sdk/toolchain' \
    -D'WASI_SDK_BUILD_TOOLCHAIN=ON' \
    -D'CMAKE_INSTALL_PREFIX=build/wasi-sdk/install'

cmake --build 'build/wasi-sdk/toolchain' --target install

###########################################################
#   Build a WASI sysroot                                  #
###########################################################

cmake -G Ninja -S './3rd/wasi-sdk' \
    -B 'build/wasi-sdk/sysroot' \
    -D'CMAKE_INSTALL_PREFIX=../install' \
    -D'CMAKE_TOOLCHAIN_FILE=../install/share/cmake/wasi-sdk.cmake' \
    -D'CMAKE_C_COMPILER_WORKS=ON' \
    -D'CMAKE_CXX_COMPILER_WORKS=ON'

# TODO: To be implemented!
cmake --build 'build/wasi-sdk/sysroot' --target install
