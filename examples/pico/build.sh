#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
export PATH="$root/tools/bin:$PATH"
export CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc
export BINDGEN_EXTRA_CLANG_ARGS="--target=arm-linux-gnueabihf -I$root/examples/pico/cross-include -I/usr/arm-linux-gnueabihf/include"
cargo +nightly build --offline --target-dir "$root/target" -p wasm-direct --no-default-features --features dylib-polytime,runtime-interpreter --profile production --target armv7-unknown-linux-gnueabihf
cargo +polyasm-stage1-llvm --config 'target.polyasm32-unknown-unknown.rustflags=["-Zcodegen-backend=llvm", "-Cdebuginfo=0"]' build --offline --target-dir "$root/target-llvm-guest" -p wasm-direct-example-pico-guest --profile nostd --target polyasm32-unknown-unknown --no-default-features
python3 examples/pico/package.py
