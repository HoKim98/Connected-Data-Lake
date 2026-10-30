#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu

GUEST_COMPONENT=${1-}
case "$GUEST_COMPONENT" in
    kv) GUEST_FEATURES=wasm-direct-kv/links ;;
    relay) GUEST_FEATURES=wasm-direct-relay/relay ;;
    webui) GUEST_FEATURES=wasm-direct-webui/accounts,wasm-direct-webui/winget ;;
    *)
        printf 'Choose kv, relay or webui.\n' >&2
        exit 2
        ;;
esac
shift

GUEST_REPOSITORY=${GUEST_REPOSITORY:-/home/h/Library/Connected-Data-Lake}
GUEST_OUTPUT=${GUEST_OUTPUT:-/mnt/build/connected-data-lake}
GUEST_BUILD_IMAGE=localhost/wasm-direct-controller:latest
GUEST_COMPILER=${GUEST_COMPILER:-$GUEST_OUTPUT/artifacts/3rd/rust/build/x86_64-unknown-linux-gnu/lane-llvm.accounts/bin/rustc}
GUEST_CARGO=${GUEST_CARGO:-/home/h/.rustup/toolchains/nightly-2026-10-08-x86_64-unknown-linux-gnu/bin/cargo}
GUEST_TARGET=$GUEST_OUTPUT/target/$GUEST_COMPONENT-guest
GUEST_LOCKFILE=${GUEST_LOCKFILE:-$GUEST_TARGET/resolver/Cargo.lock}
GUEST_IMAGE_REPOSITORY=${GUEST_IMAGE_REPOSITORY:-localhost/wasm-direct-$GUEST_COMPONENT-guest}
GUEST_IMAGE=$GUEST_IMAGE_REPOSITORY:latest

case "${1-}" in
    guest)
        mkdir -p "$(dirname "$GUEST_LOCKFILE")"
        if [ ! -f "$GUEST_LOCKFILE" ]; then
            cp "$GUEST_REPOSITORY/Cargo.lock" "$GUEST_LOCKFILE"
        fi
        set -- "$GUEST_CARGO" build --offline \
            --config "resolver.lockfile-path=\"$GUEST_LOCKFILE\"" \
            -j 4 -p "wasm-direct-$GUEST_COMPONENT" -p polyasm \
            --lib --no-default-features \
            --features "$GUEST_FEATURES,polyasm/skip-verify" \
            --target polyasm32-unknown-unknown --release \
            --target-dir "$GUEST_TARGET"
        ;;
    image)
        mkdir -p "$GUEST_TARGET/image/modules"
        cp "$GUEST_TARGET/polyasm32-unknown-unknown/release/wasm_direct_$GUEST_COMPONENT.poly" \
            "$GUEST_TARGET/image/modules/wasm_direct_$GUEST_COMPONENT.poly"
        docker build --network none \
            --file "$GUEST_REPOSITORY/deploy/Container.$GUEST_COMPONENT" \
            --tag "$GUEST_IMAGE" "$GUEST_TARGET/image"
        exit 0
        ;;
    *)
        printf 'Usage: sh hack/%s/build.sh guest|image\n' "$GUEST_COMPONENT" >&2
        exit 2
        ;;
esac

exec docker run --rm --network host \
    --mount type=bind,src=/usr,dst=/usr,readonly \
    --mount type=bind,src=/lib,dst=/lib,readonly \
    --mount type=bind,src=/lib64,dst=/lib64,readonly \
    --mount type=bind,src=/bin,dst=/bin,readonly \
    --mount type=bind,src=/etc/alternatives,dst=/etc/alternatives,readonly \
    --mount "type=bind,src=$GUEST_REPOSITORY,dst=$GUEST_REPOSITORY,readonly" \
    --mount "type=bind,src=$GUEST_OUTPUT,dst=$GUEST_OUTPUT" \
    --mount "type=bind,src=$GUEST_OUTPUT/artifacts,dst=$GUEST_OUTPUT/artifacts,readonly" \
    --mount type=bind,src=/mnt/build/home-cargo,dst=/mnt/build/home-cargo \
    --mount type=bind,src=/mnt/build/home-rustup,dst=/mnt/build/home-rustup,readonly \
    --mount type=bind,src=/home/h/.cargo,dst=/home/h/.cargo \
    --mount type=bind,src=/home/h/.rustup,dst=/home/h/.rustup,readonly \
    --env CARGO_HOME=/home/h/.cargo \
    --env RUSTUP_HOME=/home/h/.rustup \
    --env "RUSTC=$GUEST_COMPILER" \
    --env POLYTIME_LLVM_STUB_UNLOWERABLE=false \
    --env 'RUSTFLAGS=--cfg=tokio_unstable -Zcodegen-backend=llvm -Znext-solver=globally' \
    --env CC=/usr/bin/gcc \
    --env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc \
    --env PATH=/home/h/.cargo/bin:/usr/lib/llvm-21/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    --workdir "$GUEST_REPOSITORY" \
    --entrypoint /usr/bin/env "$GUEST_BUILD_IMAGE" "$@"
