#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -ux

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
RUST_ROOT="$REPO_ROOT/3rd/rust"
# Bootstrap writes its artifacts under the compiler source tree.
BUILD_ROOT="$RUST_ROOT/build/x86_64-unknown-linux-gnu"
STAGE_ROOT="$BUILD_ROOT/stage1"
HOST='x86_64-unknown-linux-gnu'
TOOLCHAIN="${POLYASM_TOOLCHAIN:-polyasm-stage1}"

# The lowering lane this run installs a sysroot for. The two lanes compile the
# target library with different codegen backends, so each lane snapshots the
# stage into a stage root of its own below.
LANE="${POLYASM_LANE:-cranelift}"

# The three PolyASM tuples are one architecture at three pointer widths, and
# each tuple carries a sysroot of its own. One invocation below builds all
# three, and each one reports its `cfg` before the lane is linked.
POLYASM_TARGETS="${POLYASM_TARGETS:-polyasm-unknown-unknown polyasm32-unknown-unknown polyasm64-unknown-unknown}"

# Both lanes compile for the PolyASM triples themselves, because both backends
# emit `.poly` bytecode and `rustc_interface` takes either. The backend that
# builds the target library sets the lanes apart, and the snapshot below keeps
# each lane in a stage root of its own.
LANE_FLAGS_cranelift=''
LANE_FLAGS_llvm='-Zcodegen-backend=llvm'
LANE_SUFFIX_cranelift=''
LANE_SUFFIX_llvm='-llvm'

# An unknown lane name leaves these unset, and `set -u` ends the run.
eval "LANE_FLAGS=\"\$LANE_FLAGS_$LANE\""
eval "LANE_SUFFIX=\"\$LANE_SUFFIX_$LANE\""

LANE_ROOT="$BUILD_ROOT/lane-$LANE"
LANE_TOOLCHAIN="$TOOLCHAIN$LANE_SUFFIX"

# Bootstrap appends the environment's rustflags after its own, on purpose, so
# a target-scoped variable is what overrides the backend it pins for a target.
# Scoping it to this lane's targets leaves every other target alone.
for LANE_TARGET in $POLYASM_TARGETS; do
    LANE_ENV="CARGO_TARGET_$(printf '%s' "$LANE_TARGET" | tr 'a-z.-' 'A-Z__')_RUSTFLAGS"
    export "$LANE_ENV=$LANE_FLAGS"
    printf 'lane_rustflags\t%s=%s\n' "$LANE_ENV" "$LANE_FLAGS"
done

# The comma-joined spelling `x.py --target` wants.
BUILD_TARGETS="$HOST"
for LANE_TARGET in $POLYASM_TARGETS; do
    BUILD_TARGETS="$BUILD_TARGETS,$LANE_TARGET"
done

# The stamps bootstrap reads to mark a step done. Clearing them rebuilds the
# step, and each stamp's presence prints before it goes.
COMPILER_STAMP="$BUILD_ROOT/stage1-rustc/$HOST/release/.librustc-stamp"
BACKEND_STAMP="$BUILD_ROOT/stage1-codegen/$HOST/release/.librustc_codegen_cranelift-stamp"
HOST_LIB_STAMP="$BUILD_ROOT/stage1-std/$HOST/dist/.libstd-stamp"

printf '=== 0/7 lane ===\n'
printf 'lane\t%s\n' "$LANE"
printf 'lane_targets\t%s\n' "$POLYASM_TARGETS"
printf 'lane_toolchain\t%s\n' "$LANE_TOOLCHAIN"
printf 'lane_stage_root\t%s\n' "$LANE_ROOT"
printf 'build_targets\t%s\n' "$BUILD_TARGETS"

printf '\n=== 1/7 clearing the stage1 build stamps ===\n'
printf 'compiler_stamp_present\t%s\n' "$(timeout 60 ls "$COMPILER_STAMP" 2>/dev/null | wc -l)"
printf 'backend_stamp_present\t%s\n' "$(timeout 60 ls "$BACKEND_STAMP" 2>/dev/null | wc -l)"
printf 'host_lib_stamp_present\t%s\n' "$(timeout 60 ls "$HOST_LIB_STAMP" 2>/dev/null | wc -l)"
LANE_LIB_STAMPS=''
for LANE_TARGET in $POLYASM_TARGETS; do
    LANE_LIB_STAMP="$BUILD_ROOT/stage1-std/$LANE_TARGET/dist/.libstd-stamp"
    printf 'lane_lib_stamp_present\t%s\t%s\n' "$LANE_TARGET" "$(timeout 60 ls "$LANE_LIB_STAMP" 2>/dev/null | wc -l)"
    LANE_LIB_STAMPS="$LANE_LIB_STAMPS $LANE_LIB_STAMP"
done
timeout 300 rm -rf "$BUILD_ROOT/stage1-rustc/$HOST/release/.fingerprint" "$COMPILER_STAMP" "$BACKEND_STAMP" "$HOST_LIB_STAMP" $LANE_LIB_STAMPS
printf 'stamps_cleared\t%s\n' "$?"

printf '\n=== 2/7 building the stage1 compiler ===\n'
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 compiler
COMPILER_EXIT="$?"; printf 'compiler_exit\t%s\n' "$COMPILER_EXIT"; [ "$COMPILER_EXIT" -eq 0 ] || exit "$COMPILER_EXIT"

printf '\n=== 3/7 building the cranelift codegen backend ===\n'
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 rustc_codegen_cranelift
BACKEND_EXIT="$?"; printf 'backend_exit\t%s\n' "$BACKEND_EXIT"; [ "$BACKEND_EXIT" -eq 0 ] || exit "$BACKEND_EXIT"

printf '\n=== 4/7 building the host and PolyASM sysroots ===\n'
# Every target goes in one invocation: every sysroot-building step recreates
# the stage's sysroot before it installs into it, so a second invocation would
# remove what the first one put there.
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 --target "$BUILD_TARGETS" library
SYSROOT_EXIT="$?"; printf 'sysroot_exit\t%s\n' "$SYSROOT_EXIT"; [ "$SYSROOT_EXIT" -eq 0 ] || exit "$SYSROOT_EXIT"

# Every build above reports zero before this point, and the snapshot source
# exists before the previous lane root goes.
[ -x "$STAGE_ROOT/bin/rustc" ]
STAGE_PRESENT="$?"; printf 'stage_rustc_present\t%s\n' "$STAGE_PRESENT"; [ "$STAGE_PRESENT" -eq 0 ] || exit "$STAGE_PRESENT"
for LANE_TARGET in $POLYASM_TARGETS; do
    [ -d "$STAGE_ROOT/lib/rustlib/$LANE_TARGET/lib" ]
    STAGE_LIB_PRESENT="$?"
    printf 'stage_lib_present\t%s\t%s\n' "$LANE_TARGET" "$STAGE_LIB_PRESENT"
    [ "$STAGE_LIB_PRESENT" -eq 0 ] || exit "$STAGE_LIB_PRESENT"
done

printf '\n=== 5/7 snapshotting the stage into the %s lane root ===\n' "$LANE"
# Bootstrap recreates the shared stage root on each run, so each lane links a
# snapshot of it. Bootstrap removes and rebuilds those trees in place of
# writing through them, so a hardlink snapshot is a private copy that shares
# its blocks. The path prints before it goes, and a path outside `lane-*` stops the
# run.
printf 'lane_root_to_clear\t%s\n' "$LANE_ROOT"
case "$LANE_ROOT" in
    "$BUILD_ROOT"/lane-*) ;;
    *) printf 'lane_root_outside\t%s\n' "$LANE_ROOT"; exit 1 ;;
esac
timeout 900 rm -rf "$LANE_ROOT"
printf 'lane_root_cleared\t%s\n' "$?"
timeout 900 cp -al "$STAGE_ROOT" "$LANE_ROOT"
LANE_COPY_EXIT="$?"; printf 'lane_root_populated\t%s\n' "$LANE_COPY_EXIT"; [ "$LANE_COPY_EXIT" -eq 0 ] || exit "$LANE_COPY_EXIT"

printf '\n=== 6/7 linking the %s toolchain ===\n' "$LANE_TOOLCHAIN"
timeout 300 rustup toolchain link "$LANE_TOOLCHAIN" "$LANE_ROOT"
printf 'link_exit\t%s\n' "$?"
printf 'installed_rustc\t'
timeout 60 ls -la --time-style=+%m-%d.%H:%M "$LANE_ROOT/bin/rustc"
printf 'host_libs\t%s\n' "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$HOST/lib" | wc -l)"
printf 'lane_backends\t%s\n' "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$HOST/codegen-backends" | wc -l)"
printf 'sibling_lanes\t%s\n' "$(timeout 60 ls -d "$BUILD_ROOT"/lane-* 2>/dev/null | wc -l)"
for LANE_TARGET in $POLYASM_TARGETS; do
    printf 'lane_libs\t%s\t%s\n' "$LANE_TARGET" "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$LANE_TARGET/lib" | wc -l)"
    LANE_CFG="$(timeout 300 "$LANE_ROOT/bin/rustc" --target "$LANE_TARGET" --print cfg)" && CFG_EXIT=0 || CFG_EXIT=$?
    printf 'lane_cfg\t%s\t%s\n' "$LANE_TARGET" "$(printf '%s\n' "$LANE_CFG" | grep -E '^target_(arch|abi|pointer_width)=' | tr '\n' ' ')"
    printf 'cfg_exit\t%s\t%s\n' "$LANE_TARGET" "$CFG_EXIT"
    [ "$CFG_EXIT" -eq 0 ] || exit "$CFG_EXIT"
done

# The Cranelift lane runs its frontend inside the compiler: the backend links
# `polytime-frontend-cranelift` as a library and runs the interchange link in
# process, so its lane root is complete here.
if [ "$LANE" = cranelift ]; then
    printf '\n=== 7/7 the cranelift lane links its frontend in process ===\n'
    exit 0
fi

# The LLVM lane reaches the PolyASM lowering through a program: rustc links its
# own LLVM statically and the frontend links the system one, and two of them in
# one address space abort on the first duplicate option registration.
# `rustc_codegen_llvm` runs this binary from the sysroot of the rustc that runs
# it, so the LLVM lane root holds both.
printf '\n=== 7/7 installing the PolyASM LLVM emitter ===\n'
EMITTER_TARGET="$BUILD_ROOT/emitter"
# `tracing` names every record the lowering stubs with a `trap`, on the error
# stream of the compiler that runs the emitter. The emitter is a crate of the
# repository's own workspace, so Cargo starts in the repository root and reads
# the repository's configuration; the compiler tree's configuration replaces
# the registry with the compiler's vendored sources.
timeout 3600 env -C "$REPO_ROOT" CARGO_TARGET_DIR="$EMITTER_TARGET" RUSTC_BOOTSTRAP=1 cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" -p polytime-frontend-llvm --bin polyasm-llvm-emit --features std,tracing
EMITTER_EXIT="$?"; printf 'emitter_build_exit\t%s\n' "$EMITTER_EXIT"; [ "$EMITTER_EXIT" -eq 0 ] || exit "$EMITTER_EXIT"
timeout 300 install -m 0755 "$EMITTER_TARGET/release/polyasm-llvm-emit" "$LANE_ROOT/bin/polyasm-llvm-emit"
printf 'emitter_installed\t%s\n' "$?"
printf 'emitter\t'
timeout 60 ls -la --time-style=+%m-%d.%H:%M "$LANE_ROOT/bin/polyasm-llvm-emit"
