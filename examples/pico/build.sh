#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
export PATH="$root/tools/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
export CARGO_NET_OFFLINE=true
export CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc
export BINDGEN_EXTRA_CLANG_ARGS="--target=arm-linux-gnueabihf -I$root/examples/pico/cross-include -I/usr/arm-linux-gnueabihf/include"
cargo +nightly build -p wasm-direct --no-default-features --features dylib-polytime,runtime-interpreter --profile production --target armv7-unknown-linux-gnueabihf
LLVM_SYS_211_PREFIX=/usr/lib/llvm-21 cargo +nightly build -p polytime-frontend-llvm --bin polyasm-llvm-emit --features tracing --profile production
emitter="$CARGO_TARGET_DIR/production/polyasm-llvm-emit"
CARGO_TARGET_DIR="$root/target-llvm-guest" POLYASM_LLVM_EMITTER="$emitter" RUSTFLAGS='-Zcodegen-backend=llvm -Cdebuginfo=0 --check-cfg=cfg(target_abi,values("polyasm"))' cargo +polyasm-gui build -p wasm-direct-example-pico-guest --profile nostd --target polyasm32-unknown-unknown --no-default-features
python3 examples/pico/package.py
