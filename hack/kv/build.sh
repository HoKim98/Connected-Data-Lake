#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu

KV_REPOSITORY=${KV_REPOSITORY:-/home/h/Library/Connected-Data-Lake}
KV_OUTPUT=${KV_OUTPUT:-/mnt/build/connected-data-lake}
KV_IMAGE=${KV_IMAGE:-localhost/wasm-direct-controller:0.1.0.20261026-assembly}
KV_COMPILER=${KV_COMPILER:-$KV_OUTPUT/artifacts/3rd/rust/build/x86_64-unknown-linux-gnu/lane-llvm.accounts/bin/rustc}
KV_CARGO=${KV_CARGO:-/home/h/.rustup/toolchains/nightly-2026-10-08-x86_64-unknown-linux-gnu/bin/cargo}
KV_LOCKFILE=${KV_LOCKFILE:-$KV_OUTPUT/target/kv-guest/resolver/Cargo.lock}

case "${1-}" in
    guest)
        mkdir -p "$(dirname "$KV_LOCKFILE")"
        if [ ! -f "$KV_LOCKFILE" ]; then
            cp "$KV_REPOSITORY/Cargo.lock" "$KV_LOCKFILE"
        fi
        set -- "$KV_CARGO" build --offline \
            --config "resolver.lockfile-path=\"$KV_LOCKFILE\"" \
            -j 4 -p wasm-direct-kv -p polyasm \
            --lib --no-default-features \
            --features wasm-direct-kv/links,polyasm/skip-verify \
            --target polyasm32-unknown-unknown --release \
            --target-dir "$KV_OUTPUT/target/kv-guest"
        ;;
    image)
        KV_GUEST_IMAGE=${KV_GUEST_IMAGE:?Set KV_GUEST_IMAGE to the SCRATCH guest image tag}
        mkdir -p "$KV_OUTPUT/target/kv-guest/image/modules"
        cp "$KV_OUTPUT/target/kv-guest/polyasm32-unknown-unknown/release/wasm_direct_kv.poly" \
            "$KV_OUTPUT/target/kv-guest/image/modules/wasm_direct_kv.poly"
        exec docker build --network none \
            --file "$KV_REPOSITORY/deploy/Container.kv" \
            --tag "$KV_GUEST_IMAGE" "$KV_OUTPUT/target/kv-guest/image"
        ;;
    *)
        printf 'Usage: sh hack/kv/build.sh guest|image\n' >&2
        exit 2
        ;;
esac

exec docker run --rm --network host \
    --mount type=bind,src=/usr,dst=/usr,readonly \
    --mount type=bind,src=/lib,dst=/lib,readonly \
    --mount type=bind,src=/lib64,dst=/lib64,readonly \
    --mount type=bind,src=/bin,dst=/bin,readonly \
    --mount type=bind,src=/etc/alternatives,dst=/etc/alternatives,readonly \
    --mount "type=bind,src=$KV_REPOSITORY,dst=$KV_REPOSITORY,readonly" \
    --mount "type=bind,src=$KV_OUTPUT,dst=$KV_OUTPUT" \
    --mount "type=bind,src=$KV_OUTPUT/artifacts,dst=$KV_OUTPUT/artifacts,readonly" \
    --mount type=bind,src=/mnt/build/home-cargo,dst=/mnt/build/home-cargo \
    --mount type=bind,src=/mnt/build/home-rustup,dst=/mnt/build/home-rustup,readonly \
    --mount type=bind,src=/home/h/.cargo,dst=/home/h/.cargo \
    --mount type=bind,src=/home/h/.rustup,dst=/home/h/.rustup,readonly \
    --env CARGO_HOME=/home/h/.cargo \
    --env RUSTUP_HOME=/home/h/.rustup \
    --env "RUSTC=$KV_COMPILER" \
    --env POLYTIME_LLVM_STUB_UNLOWERABLE=false \
    --env 'RUSTFLAGS=--cfg=tokio_unstable -Zcodegen-backend=llvm -Znext-solver=globally' \
    --env CC=/usr/bin/gcc \
    --env CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/gcc \
    --env PATH=/home/h/.cargo/bin:/usr/lib/llvm-21/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    --workdir "$KV_REPOSITORY" \
    --entrypoint /usr/bin/env "$KV_IMAGE" "$@"
