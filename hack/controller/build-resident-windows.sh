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
CDL_ARCH=x86_64
# 교시: "빨리빨리해라"
# Cargo jobs share one jobserver with the rustc codegen threads.
CDL_JOBS=8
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
        --arch) CDL_ARCH=$2 ;;
        --jobs) CDL_JOBS=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done
[ -d "$CDL_SOURCE" ] && [ -d "$CDL_ARTIFACTS" ] \
    && [ -d "$CDL_SDK" ] && [ -f "$CDL_ICON" ] \
    && [ -x "$CDL_COMPILER" ] \
    && [ -n "$CDL_OUTPUT" ] && [ -n "$CDL_IMAGE" ] || exit 2
mkdir -p "$CDL_OUTPUT"
case "$CDL_ARCH" in
    x86_64) CDL_LIB=x64 ;;
    aarch64) CDL_LIB=arm64 ;;
    *) exit 2 ;;
esac
CDL_TARGET=$CDL_ARCH-pc-windows-msvc
CDL_ENV=$(printf "%s" "$CDL_TARGET" | tr - _)
CDL_LINKER=CARGO_TARGET_$(printf "%s" "$CDL_ENV" | tr "[:lower:]" "[:upper:]")_LINKER
CDL_ICON_DIRECTORY=${CDL_ICON%/*}
CDL_TOOLCHAIN=${CDL_COMPILER%/bin/*}
CDL_LIBRARY=$(readlink -f "$CDL_TOOLCHAIN/lib/rustlib/src/rust")
[ -d "$CDL_LIBRARY" ] || exit 2

# 교시: "wasm-direct-core 는 절대로 수정하지 마라."
# The complete source, SDK, compiler and icon inputs stay read-only.
exec docker run --rm --user 0 \
    --name data-pond-resident-shared-build-$CDL_ARCH \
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
    --mount type=bind,src=/home/h/Library/Connected-Data-Lake/3rd/rust/library,dst=/home/h/Library/Connected-Data-Lake/3rd/rust/library,readonly \
    --mount type=bind,src="$CDL_OUTPUT",dst="$CDL_OUTPUT" \
    --mount type=bind,src="$CDL_ICON_DIRECTORY",dst="$CDL_ICON_DIRECTORY",readonly \
    --mount type=bind,src="$CDL_SDK",dst="$CDL_SDK",readonly \
    --mount type=bind,src="$CDL_TOOLCHAIN",dst="$CDL_TOOLCHAIN",readonly \
    --mount type=bind,src="$CDL_LIBRARY",dst="$CDL_LIBRARY",readonly \
    --workdir "$CDL_SOURCE" \
    --env WASM_DIRECT_WINDOWS_ICON="$CDL_ICON" \
    --env RUSTC_WRAPPER="$CDL_SOURCE/hack/controller/rustc-shared-windows.sh" \
    --env CC_$CDL_ENV=/usr/bin/clang-cl-21 \
    --env AR_$CDL_ENV=/usr/bin/llvm-lib-21 \
    --env "CFLAGS_$CDL_ENV=-imsvc$CDL_SDK/msvc/include -imsvc$CDL_SDK/sdk/Include/10.0.26100.0/ucrt -imsvc$CDL_SDK/sdk/Include/10.0.26100.0/shared -imsvc$CDL_SDK/sdk/Include/10.0.26100.0/um" \
    --env CARGO_HOME=/home/h/.cargo \
    --env RUSTC="$CDL_COMPILER" \
    --env "$CDL_LINKER"=/usr/bin/lld-link-21 \
    --env "RUSTFLAGS=--cfg=tokio_unstable -Zexport-executable-symbols -Znext-solver=globally -Zembed-metadata=yes -Lnative=$CDL_SDK/msvc/lib/$CDL_LIB -Lnative=$CDL_SDK/sdk/Lib/10.0.26100.0/um/$CDL_LIB -Lnative=$CDL_SDK/sdk/Lib/10.0.26100.0/ucrt/$CDL_LIB" \
    "$CDL_IMAGE" -c \
    'exec /home/h/.rustup/toolchains/nightly-2026-10-08-x86_64-unknown-linux-gnu/bin/cargo build -j"$3" -Zbuild-std=std,panic_abort --release --locked --target "$2" -p wasm-direct-controller --lib --bin wasm-direct-controller --features accounts,lifecycle,filesystem,desktop,inventory,vpn,relay,routing,wasm-direct-core/ring --target-dir "$1"' \
    sh "$CDL_OUTPUT" "$CDL_TARGET" "$CDL_JOBS"
