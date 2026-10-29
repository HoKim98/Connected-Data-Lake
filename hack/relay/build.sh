#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu

RELAY_REPOSITORY=${RELAY_REPOSITORY:-/home/h/Library/Connected-Data-Lake}
RELAY_OUTPUT=${RELAY_OUTPUT:-/mnt/build/connected-data-lake}
RELAY_IMAGE=${RELAY_IMAGE:-localhost/wasm-direct-controller:0.1.0.20261026-assembly}
RELAY_COMPILER=${RELAY_COMPILER:-$RELAY_OUTPUT/artifacts/3rd/rust/build/x86_64-unknown-linux-gnu/lane-llvm.accounts/bin/rustc}
RELAY_CARGO=${RELAY_CARGO:-/home/h/.rustup/toolchains/nightly-2026-10-08-x86_64-unknown-linux-gnu/bin/cargo}
RELAY_LOCKFILE=${RELAY_LOCKFILE:-$RELAY_OUTPUT/target/relay-guest/resolver/Cargo.lock}

case "${1-}" in
    guest)
        mkdir -p "$(dirname "$RELAY_LOCKFILE")"
        if [ ! -f "$RELAY_LOCKFILE" ]; then
            cp "$RELAY_REPOSITORY/Cargo.lock" "$RELAY_LOCKFILE"
        fi
        set -- "$RELAY_CARGO" build --offline \
            --config "resolver.lockfile-path=\"$RELAY_LOCKFILE\"" \
            -j 4 -p wasm-direct-relay -p polyasm \
            --lib --no-default-features \
            --features wasm-direct-relay/relay,polyasm/skip-verify \
            --target polyasm32-unknown-unknown --release \
            --target-dir "$RELAY_OUTPUT/target/relay-guest"
        ;;
    image)
        RELAY_GUEST_IMAGE=${RELAY_GUEST_IMAGE:?Set RELAY_GUEST_IMAGE to the SCRATCH guest image tag}
        mkdir -p "$RELAY_OUTPUT/target/relay-guest/image/modules"
        cp "$RELAY_OUTPUT/target/relay-guest/polyasm32-unknown-unknown/release/wasm_direct_relay.poly" \
            "$RELAY_OUTPUT/target/relay-guest/image/modules/wasm_direct_relay.poly"
        exec docker build --network none \
            --file "$RELAY_REPOSITORY/deploy/Container.relay" \
            --tag "$RELAY_GUEST_IMAGE" "$RELAY_OUTPUT/target/relay-guest/image"
        ;;
    *)
        printf 'Usage: sh hack/relay/build.sh guest|image\n' >&2
        exit 2
        ;;
esac

exec docker run --rm --network host \
    --mount type=bind,src=/usr,dst=/usr,readonly \
    --mount type=bind,src=/lib,dst=/lib,readonly \
    --mount type=bind,src=/lib64,dst=/lib64,readonly \
    --mount type=bind,src=/bin,dst=/bin,readonly \
    --mount type=bind,src=/etc/alternatives,dst=/etc/alternatives,readonly \
    --mount "type=bind,src=$RELAY_REPOSITORY,dst=$RELAY_REPOSITORY,readonly" \
    --mount "type=bind,src=$RELAY_OUTPUT,dst=$RELAY_OUTPUT" \
    --mount "type=bind,src=$RELAY_OUTPUT/artifacts,dst=$RELAY_OUTPUT/artifacts,readonly" \
    --mount type=bind,src=/mnt/build/home-cargo,dst=/mnt/build/home-cargo \
    --mount type=bind,src=/mnt/build/home-rustup,dst=/mnt/build/home-rustup,readonly \
    --mount type=bind,src=/home/h/.cargo,dst=/home/h/.cargo \
    --mount type=bind,src=/home/h/.rustup,dst=/home/h/.rustup,readonly \
    --env CARGO_HOME=/home/h/.cargo \
    --env RUSTUP_HOME=/home/h/.rustup \
    --env "RUSTC=$RELAY_COMPILER" \
    --env POLYTIME_LLVM_STUB_UNLOWERABLE=false \
    --env 'RUSTFLAGS=--cfg=tokio_unstable -Zcodegen-backend=llvm -Znext-solver=globally' \
    --env CC=/usr/bin/gcc \
    --env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc \
    --env PATH=/home/h/.cargo/bin:/usr/lib/llvm-21/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    --workdir "$RELAY_REPOSITORY" \
    --entrypoint /usr/bin/env "$RELAY_IMAGE" "$@"
