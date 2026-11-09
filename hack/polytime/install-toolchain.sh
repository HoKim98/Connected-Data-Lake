#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
python3 "$REPO_ROOT/contrib/polyasm-rust/build.py" all "$@"

# The rustup toolchain `polyasm-stage1-llvm` is the stage 1 compiler of
# 3rd/rust with the PolyASM driver as `rustc`, beside the WebAssembly
# libraries and the tools x.py builds in the configuration of build.py, with
# the metadata of the compiler crates the stage 1 compiler checks, which the
# `rustc_private` crates of the workspace check against.
RUST="$REPO_ROOT/3rd/rust"
HOST=x86_64-unknown-linux-gnu
BUILD="$RUST/build/$HOST"
OUTPUT=$(realpath "$RUST/build/polyasm-rust")
TOOLCHAIN="$OUTPUT/toolchain-llvm"
LIBRARIES="$OUTPUT/compiler-libraries"
COMPILER=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["compiler"])' "$OUTPUT/compiler.json")
CARGO=$(realpath "${POLYASM_STAGE0_CARGO:-$BUILD/stage0/bin/cargo}")
LOCAL=false
[ "$("$COMPILER" --version | cut -d' ' -f2 | cut -d- -f1)" = "$(cat "$RUST/src/version")" ] && LOCAL=true
TOOLS="library src/tools/cargo src/tools/rustfmt src/tools/clippy"
for STEP in "check --stage 2 src/tools/clippy" "build --stage 1 --target $HOST,wasm32-unknown-unknown,wasm32-wasip2 $TOOLS"; do
    # shellcheck disable=SC2086
    (cd "$OUTPUT/source" && LD_LIBRARY_PATH="$BUILD/llvm/lib" python3 x.py $STEP --src "$OUTPUT/source" \
        --set build.submodules=false --set rust.omit-git-hash=true --set build.description=extension-host \
        --set "build.local-rebuild=$LOCAL" --set "build.rustc=$COMPILER" --set "build.cargo=$CARGO" \
        --set 'rust.codegen-backends=["llvm"]' --set llvm.link-shared=true \
        --set "target.$HOST.llvm-config=$BUILD/llvm/bin/llvm-config" --set "target.wasm32-wasip2.wasi-root=$BUILD/wasi-root")
done

# The driver links the extension and the compiler libraries the extension
# build reads, with the compiler that builds the extension.
EXTERNS=$(python3 -c 'import json, sys, pathlib; print(" ".join(f"--extern {k}={p}" for k, v in json.load(open(sys.argv[1])).items() for p in map(pathlib.Path(v).with_suffix, (".rmeta", ".so")) if p.exists()))' "$LIBRARIES/crates.json")
DEPENDENCIES=$(for DIRECTORY in "$OUTPUT"/extension/debug/build/*/*/out; do printf ' -L dependency=%s' "$DIRECTORY"; done)
rm -rf "$TOOLCHAIN"
cp -al "$BUILD/stage1" "$TOOLCHAIN"
cp -l "$BUILD/stage2-rustc-rmeta-artifacts/$HOST/"*.rmeta "$BUILD/stage2-rustc-rmeta-artifacts/host/"*.so \
    "$TOOLCHAIN/lib/rustlib/$HOST/lib"
rm "$TOOLCHAIN/bin/rustc"
# shellcheck disable=SC2086
RUSTC_BOOTSTRAP=1 "$COMPILER" --edition 2024 --crate-type bin --crate-name polyasm_rustc -C opt-level=3 \
    --sysroot "$BUILD/stage0-sysroot" -L "dependency=$LIBRARIES" -L "native=$BUILD/llvm/lib" -l dylib=LLVM \
    $EXTERNS $DEPENDENCIES --extern "polyasm_rust=$OUTPUT/extension/debug/libpolyasm_rust.rlib" \
    -C 'link-args=-Wl,-rpath,$ORIGIN/../lib' -o "$TOOLCHAIN/bin/rustc" "$RUST/compiler/polyasm-rustc/src/main.rs"
# The clippy driver links the extension the same way, beside the libraries x.py
# builds for clippy, and with `cfg(polyasm)` each compilation it runs takes the
# configuration the PolyASM driver gives it.
CLIPPY=$(sed -n '1s/^[^:]*://p' "$BUILD/stage1-tools/$HOST/release/clippy-driver.d" | tr ' ' '\n' | grep /stage1-tools/)
DEPENDENCIES="$DEPENDENCIES$(for FILE in $CLIPPY; do printf ' -L dependency=%s' "${FILE%/*}"; done)"
CRATES='anstream|clippy_config|clippy_lints|clippy_utils|color_print|declare_clippy_lint|rustc_tools_util'
CLIPPY_EXTERNS=$(for FILE in $(echo "$CLIPPY" | grep -E "/$HOST/release/.*/lib($CRATES)-"); do
    CRATE=${FILE##*/lib} && printf ' --extern %s=%s' "${CRATE%%-*}" "$FILE"; done)
RELEASE=$(grep -m1 '^version' "$RUST/src/tools/clippy/Cargo.toml" | cut -d'"' -f2)
rm "$TOOLCHAIN/bin/clippy-driver"
# shellcheck disable=SC2086
CARGO_PKG_NAME=clippy CARGO_PKG_VERSION_MAJOR=${RELEASE%%.*} CARGO_PKG_VERSION_MINOR=$(echo "$RELEASE" | cut -d. -f2) \
    CARGO_PKG_VERSION_PATCH=${RELEASE##*.} RUSTC_BOOTSTRAP=1 "$COMPILER" --edition 2024 --crate-type bin \
    --crate-name clippy_driver -C opt-level=3 --cfg polyasm --sysroot "$BUILD/stage0-sysroot" -L "dependency=$LIBRARIES" \
    -L "native=$BUILD/llvm/lib" -l dylib=LLVM $CLIPPY_EXTERNS $DEPENDENCIES \
    --extern "polyasm_rust=$OUTPUT/extension/debug/libpolyasm_rust.rlib" -C 'link-args=-Wl,-rpath,$ORIGIN/../lib' \
    -o "$TOOLCHAIN/bin/clippy-driver" "$RUST/src/tools/clippy/src/driver.rs"
cp "$BUILD/stage1-tools-bin/cargo" "$TOOLCHAIN/bin/cargo"
cp "$BUILD"/llvm/lib/libLLVM*.so* "$TOOLCHAIN/lib"
cp "$BUILD/lld/bin/lld" "$TOOLCHAIN/lib/rustlib/$HOST/bin/rust-lld"
rustup toolchain link polyasm-stage1-llvm "$TOOLCHAIN"
