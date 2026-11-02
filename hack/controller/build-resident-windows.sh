#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

CDL_SOURCE=
CDL_OUTPUT=
CDL_ARTIFACTS=
CDL_COMPILER=
CDL_SDK=
CDL_ICON=
CDL_IMAGE=
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || exit 2
    case "$1" in
        --source) CDL_SOURCE=$2 ;;
        --output) CDL_OUTPUT=$2 ;;
        --artifacts) CDL_ARTIFACTS=$2 ;;
        --compiler) CDL_COMPILER=$2 ;;
        --sdk) CDL_SDK=$2 ;;
        --icon) CDL_ICON=$2 ;;
        --image) CDL_IMAGE=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done
[ -d "$CDL_SOURCE" ] && [ -d "$CDL_ARTIFACTS" ] \
    && [ -d "$CDL_SDK" ] && [ -f "$CDL_ICON" ] \
    && [ -x "$CDL_COMPILER" ] \
    && [ -n "$CDL_OUTPUT" ] && [ -n "$CDL_IMAGE" ] || exit 2
mkdir -p "$CDL_OUTPUT"
CDL_ICON_DIRECTORY=${CDL_ICON%/*}

# 교시: "wasm-direct-core 는 절대로 수정하지 마라."
# The complete source, SDK, compiler and icon inputs stay read-only.
exec docker run --rm --user 0 \
    --name data-pond-resident-shared-build \
    --entrypoint /bin/sh \
    --mount type=bind,src=/usr,dst=/usr,readonly \
    --mount type=bind,src=/lib,dst=/lib,readonly \
    --mount type=bind,src=/lib64,dst=/lib64,readonly \
    --mount type=bind,src=/bin,dst=/bin,readonly \
    --mount type=bind,src=/etc/alternatives,dst=/etc/alternatives,readonly \
    --mount type=bind,src="$CDL_SOURCE",dst="$CDL_SOURCE",readonly \
    --mount type=bind,src=/home/h/.rustup,dst=/home/h/.rustup,readonly \
    --mount type=bind,src=/mnt/build/home-rustup,dst=/mnt/build/home-rustup,readonly \
    --mount type=bind,src=/home/h/.cargo,dst=/home/h/.cargo \
    --mount type=bind,src=/mnt/build/home-cargo,dst=/mnt/build/home-cargo \
    --mount type=bind,src="$CDL_ARTIFACTS",dst="$CDL_ARTIFACTS",readonly \
    --mount type=bind,src="$CDL_OUTPUT",dst="$CDL_OUTPUT" \
    --mount type=bind,src="$CDL_ICON_DIRECTORY",dst="$CDL_ICON_DIRECTORY",readonly \
    --mount type=bind,src="$CDL_SDK",dst="$CDL_SDK",readonly \
    --workdir "$CDL_SOURCE" \
    --env WASM_DIRECT_WINDOWS_ICON="$CDL_ICON" \
    --env RUSTC_WRAPPER="$CDL_SOURCE/hack/controller/rustc-shared-windows.sh" \
    --env CC_x86_64_pc_windows_msvc=/usr/bin/clang-cl-21 \
    --env AR_x86_64_pc_windows_msvc=/usr/bin/llvm-lib-21 \
    --env "CFLAGS_x86_64_pc_windows_msvc=-imsvc$CDL_SDK/msvc/include -imsvc$CDL_SDK/sdk/Include/10.0.26100.0/ucrt -imsvc$CDL_SDK/sdk/Include/10.0.26100.0/shared -imsvc$CDL_SDK/sdk/Include/10.0.26100.0/um" \
    --env CARGO_HOME=/home/h/.cargo \
    --env CARGO_BUILD_PIPELINING=false \
    --env RUSTC="$CDL_COMPILER" \
    --env CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=/usr/bin/lld-link-21 \
    --env "RUSTFLAGS=--cfg=tokio_unstable -Zexport-executable-symbols -Znext-solver=globally -Zembed-metadata=yes -Lnative=$CDL_SDK/msvc/lib/x64 -Lnative=$CDL_SDK/sdk/Lib/10.0.26100.0/um/x64 -Lnative=$CDL_SDK/sdk/Lib/10.0.26100.0/ucrt/x64" \
    "$CDL_IMAGE" -c \
    'exec /home/h/.rustup/toolchains/nightly-2026-10-08-x86_64-unknown-linux-gnu/bin/cargo build -j1 -Zbuild-std=std,panic_abort --release --locked --target x86_64-pc-windows-msvc -p wasm-direct-controller --lib --bin wasm-direct-controller --features accounts,lifecycle,filesystem,desktop,inventory,vpn,relay,routing,wasm-direct-core/ring --target-dir "$1"' \
    sh "$CDL_OUTPUT"
