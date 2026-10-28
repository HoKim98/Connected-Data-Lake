#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Builds the PolyASM compiler from `3rd/rust` and installs both lowering lanes
# from that one tree: the rustup toolchain `polyasm-stage1-llvm` carries the
# PolyASM target libraries the LLVM backend compiled, and `polyasm-stage1-cranelift` the
# ones the Cranelift backend compiled. A rerun rebuilds what changed since the
# previous run and swaps each lane in whole, so a build that holds a lane keeps
# reading one complete tree. Each lane installs on its own: a lane whose build
# stops keeps its previous installation, the other lanes still install, and
# the run exits with the stopped lanes named.

set -eu

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
RUST_ROOT="$REPO_ROOT/3rd/rust"
HOST='x86_64-unknown-linux-gnu'
# Bootstrap writes its artifacts under the compiler source tree.
BUILD_ROOT="$RUST_ROOT/build/$HOST"
STAGE_ROOT="$BUILD_ROOT/stage1"
# The parallel jobs every bootstrap build below runs with.
JOBS="${POLYASM_JOBS:-8}"
# The lanes this run installs, in order.
LANES="${POLYASM_LANES:-llvm cranelift}"
# The three PolyASM tuples are one architecture at three pointer widths, and
# each tuple carries a sysroot of its own.
POLYASM_TARGETS='polyasm-unknown-unknown polyasm32-unknown-unknown polyasm64-unknown-unknown'
# The WebAssembly tuples the workspace builds guests for, each with a sysroot
# of its own beside the native and PolyASM ones.
WASM_TARGETS='wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip2'
# The WASI sysroot: `lib/<tuple>` holds the crt objects and the wasi-libc each
# WASI tuple links. Without one given, the nightly toolchain's self-contained
# copies fill it.
WASI_ROOT="${POLYASM_WASI_ROOT:-$BUILD_ROOT/wasi-root}"
# The tools every lane carries beside the compiler.
TOOLS='cargo clippy rustfmt'
TOOL_BINARIES='cargo cargo-clippy clippy-driver rustfmt cargo-fmt'
# A compiler whose sources need a fix the beta stage0 lacks builds from a
# stage0 that carries the fix: POLYASM_STAGE0_RUSTC names that compiler, a
# local rebuild of the same version.
# The codegen backends each lane's stage carries, LLVM first: the compiler
# links the LLVM backend for every lane, and LLVM as the first entry keeps the
# compiler itself identical across lanes, so a lane switch rebuilds zero
# compiler crates. The Cranelift lane adds its backend beside it.
BACKENDS_llvm='rust.codegen-backends=["llvm"]'
BACKENDS_cranelift='rust.codegen-backends=["llvm", "cranelift"]'
# The rustup toolchain each lane installs as.
TOOLCHAIN_llvm='polyasm-stage1-llvm'
TOOLCHAIN_cranelift='polyasm-stage1-cranelift'
RUSTUP_TOOLCHAINS="${RUSTUP_HOME:-$HOME/.rustup}/toolchains"

BOOTSTRAP="${POLYASM_BOOTSTRAP:-$RUST_ROOT/build/bootstrap/debug/bootstrap}"
if [ ! -x "$BOOTSTRAP" ]; then
    printf 'A compiled Rust bootstrap executable is required: %s\n' "$BOOTSTRAP" >&2
    exit 1
fi

# Every target goes in one invocation: each sysroot-building step recreates
# the stage's sysroot before it installs into it, so a second invocation would
# take out what the first one put there.
BUILD_TARGETS="$HOST"
for TARGET in $POLYASM_TARGETS $WASM_TARGETS; do
    BUILD_TARGETS="$BUILD_TARGETS,$TARGET"
done

if [ -z "${POLYASM_WASI_ROOT:-}" ]; then
    NIGHTLY_RUSTLIB="$(rustup run nightly rustc --print sysroot)/lib/rustlib"
    for TARGET in wasm32-wasip1 wasm32-wasip2; do
        mkdir -p "$WASI_ROOT/lib/$TARGET"
        for OBJECT in crt1-command.o crt1-reactor.o libc.a; do
            cp "$NIGHTLY_RUSTLIB/$TARGET/lib/self-contained/$OBJECT" "$WASI_ROOT/lib/$TARGET/$OBJECT"
        done
    done
fi

# Bootstrap runs from its source root and writes into `$RUST_ROOT/build`.
cd "$RUST_ROOT"

# The compiler workspace and the Cranelift backend workspace link crates of
# this repository by path, and bootstrap builds both `--frozen` from the
# vendored sources. Resolving each workspace offline first records a
# dependency those crates gained in its lock file, from the same vendored
# sources.
STAGE0_CARGO="$BUILD_ROOT/stage0/bin/cargo"
if [ -x "$STAGE0_CARGO" ]; then
    for MANIFEST in Cargo.toml compiler/rustc_codegen_cranelift/Cargo.toml; do
        "$STAGE0_CARGO" metadata --offline --format-version 1 --manifest-path "$RUST_ROOT/$MANIFEST" >/dev/null
    done
fi

STOPPED=''
for LANE in $LANES; do
    eval "LANE_TOOLCHAIN=\"\$TOOLCHAIN_$LANE\""
    eval "LANE_BACKENDS=\"\$BACKENDS_$LANE\""

    # Bootstrap appends the environment's rustflags after its own, so a
    # target-scoped variable picks the backend that compiles that target's
    # libraries, and the host libraries stay as they are for every lane.
    set --
    for TARGET in $POLYASM_TARGETS; do
        set -- "$@" "CARGO_TARGET_$(printf '%s' "$TARGET" | tr 'a-z-' 'A-Z_')_RUSTFLAGS=-Zcodegen-backend=$LANE"
    done
    # The compiler captures the lane as the backend its PolyASM targets compile
    # with when a build names none.
    set -- "$@" "CFG_POLYASM_CODEGEN_BACKEND=$LANE" "$BOOTSTRAP" build \
        --src "$RUST_ROOT" --stage 1 --target "$BUILD_TARGETS" library $TOOLS -j "$JOBS" \
        --set "$LANE_BACKENDS" --set "build.description=$LANE_TOOLCHAIN" \
        --set build.submodules=false --set rust.omit-git-hash=true \
        --set build.python=/usr/bin/false \
        --set "target.wasm32-wasip1.wasi-root=$WASI_ROOT" \
        --set "target.wasm32-wasip2.wasi-root=$WASI_ROOT"
    if [ -n "${POLYASM_STAGE0_RUSTC:-}" ]; then
        set -- "$@" --set "build.rustc=$POLYASM_STAGE0_RUSTC" --set build.local-rebuild=true \
            --set "build.cargo=${POLYASM_STAGE0_CARGO:-$BUILD_ROOT/stage0/bin/cargo}"
    fi
    # The tools build for the host alone, in the same invocation as the
    # libraries, so the sysroot it recreates keeps every target.
    # The lane name in the version description keeps the build caches of the
    # two lanes apart.
    if ! env "$@"; then
        STOPPED="$STOPPED $LANE"
        continue
    fi

    # Bootstrap recreates the shared stage on each run, so each lane links a
    # snapshot of it. Two slots hold a lane: the install fills the slot the
    # lane link leaves free with a hardlink snapshot, which shares its blocks
    # with the stage, and then turns the link to it in one rename. The slot
    # the link leaves keeps the previous build until the next install.
    LANE_LINK="$BUILD_ROOT/lane-$LANE"
    if [ "$(readlink "$LANE_LINK" || true)" = "lane-$LANE.a" ]; then
        SLOT="lane-$LANE.b"
        FREE_SLOT="lane-$LANE.a"
    else
        SLOT="lane-$LANE.a"
        FREE_SLOT="lane-$LANE.b"
    fi
    rm -rf "${BUILD_ROOT:?}/$SLOT"
    cp -al "$STAGE_ROOT" "$BUILD_ROOT/$SLOT"
    # The tools go beside the compiler, so the rustup toolchain runs them.
    for TOOL in $TOOL_BINARIES; do
        if [ ! -e "$BUILD_ROOT/$SLOT/bin/$TOOL" ]; then
            cp "$BUILD_ROOT/stage1-tools-bin/$TOOL" "$BUILD_ROOT/$SLOT/bin/$TOOL"
        fi
    done

    # A lane root from before the slots is a whole directory; it moves to the
    # other slot name, where the next install replaces it.
    if [ -d "$LANE_LINK" ] && [ ! -L "$LANE_LINK" ]; then
        rm -rf "${BUILD_ROOT:?}/$FREE_SLOT"
        mv -T "$LANE_LINK" "$BUILD_ROOT/$FREE_SLOT"
    fi
    ln -sfn "$SLOT" "$LANE_LINK.next"
    mv -T "$LANE_LINK.next" "$LANE_LINK"

    # The rustup link names the lane link, so it follows every swap.
    if [ "$(readlink "$RUSTUP_TOOLCHAINS/$LANE_TOOLCHAIN" || true)" != "$LANE_LINK" ]; then
        rustup toolchain link "$LANE_TOOLCHAIN" "$LANE_LINK"
    fi
    printf 'installed\t%s\t%s\n' "$LANE_TOOLCHAIN" "$BUILD_ROOT/$SLOT"
done

# Both lanes run their PolyASM frontends inside the compiler: the Cranelift
# backend links `polytime-frontend-cranelift` and `rustc_codegen_llvm` links
# `polytime-frontend-llvm`, each as a library, so each installed lane root is
# complete here.
if [ -n "$STOPPED" ]; then
    printf 'stopped lanes:%s\n' "$STOPPED"
    exit 1
fi
