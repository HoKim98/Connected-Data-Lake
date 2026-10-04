#!/usr/bin/env bash
# polydoom convenience commands: builds, CPU and GPU runs, ssh -Y play, node staging, X11 screens, the RNGD path.
#
#   ./polydoom.sh build                      guest .poly (play-build) + viewer (x86_64)
#   ./polydoom.sh lean                       stage1-current guest .poly with core/alloc rebuilt for panic=immediate-abort
#   ./polydoom.sh play-build                 guest .poly (polyasm-stage1-current, cranelift) = $PLAY_POLY = $POLY
#   ./polydoom.sh cpu [doom args...]         guest on wasm-direct alone, last frame to PNG
#   ./polydoom.sh play [play.sh options...]  DOOM on your X11 screen (ssh -Y): wasm-direct run alone, see play.sh
#   ./polydoom.sh play-stage                 play.sh + play-npu.sh + npu-vm.sh, $PLAY_WASM_DIRECT, $PLAY_POLY and WADs to
#                                            $NODE:$NODE_DIR, then one LLVM AOT compile there fills $NODE_DIR/llvmaot-cache
#   ./polydoom.sh npu-build                  $NPU_WASM_DIRECT (wasm-direct with $NPU_FEATURES) + own furiosa_rngd.ko,
#                                            polytime-npu-claim and polylogy_control.poly beside it
#   ./polydoom.sh npu-stage                  play-stage, then $NPU_WASM_DIRECT as wasm-direct-npu, its furiosa_rngd.ko,
#                                            polytime-npu-claim, polylogy_control.poly, and the
#                                            VM kernel and 9p modules ($NPU_KERNEL_STAGE on the node) to $NODE:$NODE_DIR/vm
#   ./polydoom.sh viewer [viewer options...] GPU viewer spawns the guest (file protocol)
#   ./polydoom.sh node [doom args...]        headless GPU viewer on the NPU node from $NODE_DIR/viewer-node, shots come back
#   ./polydoom.sh rngd-compile [options...]  NPU-marked entries of $POLY to AArch64 PE images in $RNGD_OUT
#   ./polydoom.sh rngd-emulate [runner options...]  DOOM on the emulated RNGD PE, PNGs in $SHOTS/rngd-emulate
#   ./polydoom.sh rngd-stage                 x86_64 polydoom-rngd, program cache, guest, WADs, firmware, own module, VM script to $NODE
#   ./polydoom.sh rngd-watch                 ssh -Y into $NODE and watch/play the real-card run (serve) in an X11 window
#   ./polydoom.sh x11 local|node [xvfb]      CPU guest + GPU viewer window on an X11 screen, X11 keys, root captures (x11/*.sh)
#
# Environment knobs (defaults in brackets):
#   POLYDOOM_TARGET [/mnt/build/polydoom/target]   cargo target dir
#   WASM_DIRECT [/mnt/build/polydoom/bin/wasm-direct-production]   machine-host AOT lane, built from this tree
#   PLAY_WASM_DIRECT [/mnt/build/polydoom/bin/wasm-direct-llvm]   play runtime (LLVM AOT lane, POLYTIME_EMITTER=llvm), staged as wasm-direct-llvm
#   NPU_WASM_DIRECT [/mnt/build/polydoom/bin/wasm-direct-npu]   play --npu runtime, staged as wasm-direct-npu
#   NPU_FEATURES [dylib-full,runtime-jit,wasm-direct-dylib-polytime/llvm,npu-emulate]   its cargo features (the play runtime's set plus npu)
#   NPU_TARGET [/mnt/build/polydoom/target-npu]  NPU_MODULE_WORK [/mnt/build/polydoom/own-module]  own module build
#   NPU_KERNEL_RELEASE [7.0.0-30-generic]  NPU_KERNEL_STAGE [/mnt/build/polydoom-rngd-vm/stage] (node: vmlinuz, modules/)
#   POLYDOOM_PLAY_TARGET [/mnt/build/polydoom/target-play]   cargo target dir for `play-build`
#   PLAY_POLY [$POLYDOOM_PLAY_TARGET/.../polydoom_guest.poly]   guest (play-build output), staged as polydoom_guest.poly
#   IWAD [/mnt/build/polydoom/wad/doom1.wad]
#   POLYDOOM_LEAN_TARGET [/mnt/build/polydoom/target-lean]   cargo target dir for `lean`
#   POLY [$PLAY_POLY]                              guest for `cpu`, `viewer`, `node`, `rngd-compile`, `rngd-emulate`, `rngd-stage`
#   RUN [/mnt/build/polydoom/run]                  run directory for `cpu`
#   SHOTS [/mnt/build/polydoom/shots]              PNG output
#   RNGD_OUT [/mnt/build/polydoom/rngd]            rngd-compile output directory
#   NODE [furiosa-npu-sandbox]  NODE_DIR [/mnt/build/polydoom]
#   RNGD_ARGS [-warp 1 1]  RNGD_TICS [40]          DOOM arguments and tic limit for `rngd-emulate`
#   POLYDOOM_RNGD_ROOT [/mnt/build/polydoom-rngd-vm]  node root of `rngd-stage` (stage/, work/trace/), RNGD_MODULE [own r13 furiosa_rngd.ko]
#   RNGD_FIRMWARE_DIR [/mnt/build/polytime-npu-work/marker-direct-stage]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TARGET="${POLYDOOM_TARGET:-/mnt/build/polydoom/target}"
WASM_DIRECT="${WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-production}"
PLAY_WASM_DIRECT="${PLAY_WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-llvm}"
NPU_WASM_DIRECT="${NPU_WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-npu}"
NPU_FEATURES="${NPU_FEATURES:-dylib-full,runtime-jit,wasm-direct-dylib-polytime/llvm,npu-emulate}"
NPU_TARGET="${NPU_TARGET:-/mnt/build/polydoom/target-npu}"
NPU_MODULE_WORK="${NPU_MODULE_WORK:-/mnt/build/polydoom/own-module}"
NPU_KERNEL_RELEASE="${NPU_KERNEL_RELEASE:-7.0.0-30-generic}"
NPU_KERNEL_STAGE="${NPU_KERNEL_STAGE:-/mnt/build/polydoom-rngd-vm/stage}"
PLAY_TARGET="${POLYDOOM_PLAY_TARGET:-/mnt/build/polydoom/target-play}"
PLAY_POLY="${PLAY_POLY:-$PLAY_TARGET/polyasm32-unknown-unknown/release/polydoom_guest.poly}"
IWAD="${IWAD:-/mnt/build/polydoom/wad/doom1.wad}"
RUN="${RUN:-/mnt/build/polydoom/run}"
SHOTS="${SHOTS:-/mnt/build/polydoom/shots}"
NODE="${NODE:-furiosa-npu-sandbox}"
NODE_DIR="${NODE_DIR:-/mnt/build/polydoom}"
LEAN_TARGET="${POLYDOOM_LEAN_TARGET:-/mnt/build/polydoom/target-lean}"
POLY="${POLY:-$PLAY_POLY}"
VIEWER="$TARGET/release/polydoom-viewer"

# The polydoom release build on the root workspace [profile.release]: panic=abort, opt-level 3,
# 16 codegen units, overflow checks off, debug info off, and strip=debuginfo in place of the root strip=true.
RELEASE_PROFILE=(
    CARGO_PROFILE_RELEASE_PANIC=abort
    CARGO_PROFILE_RELEASE_OPT_LEVEL=3
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
    CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false
    CARGO_PROFILE_RELEASE_DEBUG=false
    CARGO_PROFILE_RELEASE_STRIP=debuginfo
)

# One root workspace release build: $1 cargo toolchain (+name or empty), $2 target dir, the rest cargo build arguments.
cargo_release() {
    local toolchain=$1 target_dir=$2
    shift 2
    (cd "$ROOT" && env "${RELEASE_PROFILE[@]}" cargo ${toolchain:+"$toolchain"} build \
        --manifest-path "$ROOT/Cargo.toml" --target-dir "$target_dir" --release "$@")
}

# play.sh, play-npu.sh, npu-vm.sh, the play runtime, the guest and the WADs to $NODE:$NODE_DIR, then the node's LLVM AOT .so.
play_stage() {
    ssh "$NODE" "mkdir -p $NODE_DIR"
    scp -q "$HERE/play.sh" "$HERE/play-npu.sh" "$HERE/npu-vm.sh" "$IWAD" \
        /mnt/build/polydoom/wad/freedoom-0.13.0/freedoom1.wad /mnt/build/polydoom/wad/freedoom-0.13.0/freedoom2.wad \
        "$NODE:$NODE_DIR/"
    scp -q "$PLAY_POLY" "$NODE:$NODE_DIR/polydoom_guest.poly"
    scp -q "$PLAY_WASM_DIRECT" "$NODE:$NODE_DIR/wasm-direct-llvm"
    # The node compiles the .so for its own CPU once (cc links it with libc and libgcc);
    # play.sh then loads it from $NODE_DIR/llvmaot-cache in about a millisecond.
    ssh "$NODE" "chmod +x $NODE_DIR/play.sh $NODE_DIR/npu-vm.sh $NODE_DIR/wasm-direct-llvm && mkdir -p $NODE_DIR/llvmaot-cache/emit \
        && cd $NODE_DIR && POLYTIME_EMITTER=llvm POLYTIME_LLVM_AOT_CACHE=$NODE_DIR/llvmaot-cache \
        ./wasm-direct-llvm build --artifact-dir $NODE_DIR/llvmaot-cache/emit --emit so $NODE_DIR/polydoom_guest.poly \
        && rm -rf $NODE_DIR/llvmaot-cache/emit \
        && ls -la $NODE_DIR/play.sh $NODE_DIR/wasm-direct-llvm $NODE_DIR/polydoom_guest.poly $NODE_DIR/*.wad $NODE_DIR/llvmaot-cache"
}

# polyasm32 guest with the polyasm-stage1-current toolchain (cranelift, core/alloc rebuilt): $1 target dir, $2 extra rustflags.
build_guest() {
    (export CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="-Zcodegen-backend=cranelift${2:+ $2}"
        cargo_release +polyasm-stage1-current "$1" --lib -p polydoom-guest \
            --target polyasm32-unknown-unknown -Zbuild-std=core,alloc)
}

case "${1:-}" in
build)
    build_guest "$PLAY_TARGET"
    cargo_release "" "$TARGET" -p polydoom-viewer
    ls -la "$PLAY_POLY" "$VIEWER"
    ;;
lean)
    build_guest "$LEAN_TARGET" '-Zunstable-options -Cpanic=immediate-abort'
    ls -la "$LEAN_TARGET/polyasm32-unknown-unknown/release/polydoom_guest.poly"
    ;;
play-build)
    # The four NPU entries keep their marker calls (guest/src/lib.rs boot_marked, frame_marked, tic_marked, render_marked).
    build_guest "$PLAY_TARGET"
    ls -la "$PLAY_POLY"
    ;;
cpu)
    shift
    mkdir -p "$RUN" "$SHOTS"
    ln -sfn "$(realpath "$IWAD")" "$RUN/$(basename "$IWAD")"
    echo "-iwad $(basename "$IWAD") ${*:--polydoom-tics 350} -polydoom-files" > "$RUN/polydoom.args"
    head -c 516 /dev/zero > "$RUN/input"
    (cd "$RUN" && "$WASM_DIRECT" run --namespace polydoom --name play "$POLY")
    "$VIEWER" snap "$RUN/frame" "$SHOTS/cpu-last.png"
    ;;
play)
    shift
    exec "$HERE/play.sh" "$@"
    ;;
play-stage)
    play_stage
    ;;
npu-build)
    # The npu runtime: the hinted offload, the PE emulator and the LLVM AOT emitter (LLVM 21, linked in statically).
    (cd "$ROOT" && env LLVM_SYS_211_PREFIX="${LLVM_SYS_211_PREFIX:-/usr/lib/llvm-21}" cargo build --release \
        --manifest-path "$ROOT/Cargo.toml" --target-dir "$NPU_TARGET" -p wasm-direct --no-default-features \
        --features "$NPU_FEATURES")
    # The own furiosa_rngd.ko the runtime claims a card with, built from examples/furiosa-npu-driver-rngd.
    (cd "$ROOT" && cargo run --release --manifest-path "$ROOT/Cargo.toml" --target-dir "$TARGET" \
        -p furiosa-npu-driver-rngd-runner -- --work-dir "$NPU_MODULE_WORK" --target-dir "$NPU_MODULE_WORK/target" \
        --kernel-release "$NPU_KERNEL_RELEASE" build)
    # The RNGD class source and the polylogy/control work every card lease of npu-vm.sh runs through.
    (cd "$ROOT" && cargo build --release --manifest-path "$ROOT/Cargo.toml" --target-dir "$NPU_TARGET" \
        -p polytime-machine-npu --features linux --bin polytime-npu-claim)
    (cd "$ROOT" && env CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
        cargo +polyasm-stage1-current rustc -p polylogy-control --release --offline --lib --features works \
        --crate-type cdylib --target polyasm32-unknown-unknown -Zbuild-std=core,alloc --target-dir "$NPU_TARGET-poly")
    mkdir -p "$(dirname "$NPU_WASM_DIRECT")"
    cp --remove-destination "$NPU_TARGET/release/wasm-direct" "$NPU_WASM_DIRECT"
    cp --remove-destination "$NPU_MODULE_WORK/module/furiosa_rngd.ko" "$(dirname "$NPU_WASM_DIRECT")/furiosa_rngd.ko"
    cp --remove-destination "$NPU_TARGET/release/polytime-npu-claim" "$(dirname "$NPU_WASM_DIRECT")/polytime-npu-claim"
    cp --remove-destination "$NPU_TARGET-poly/polyasm32-unknown-unknown/release/polylogy_control.poly" \
        "$(dirname "$NPU_WASM_DIRECT")/polylogy_control.poly"
    ls -la "$NPU_WASM_DIRECT" "$(dirname "$NPU_WASM_DIRECT")"/{furiosa_rngd.ko,polytime-npu-claim,polylogy_control.poly}
    ;;
npu-stage)
    # play --npu on the node: wasm-direct-npu with the own module beside it, and the VM kernel and 9p modules
    # npu-vm.sh boots ($NODE_DIR/vm, the default POLYDOOM_NPU_VM_ROOT).
    play_stage
    scp -q "$NPU_WASM_DIRECT" "$NODE:$NODE_DIR/wasm-direct-npu"
    scp -q "$(dirname "$NPU_WASM_DIRECT")/furiosa_rngd.ko" "$NODE:$NODE_DIR/furiosa_rngd.ko"
    scp -q "$(dirname "$NPU_WASM_DIRECT")/polytime-npu-claim" "$(dirname "$NPU_WASM_DIRECT")/polylogy_control.poly" \
        "$NODE:$NODE_DIR/"
    ssh "$NODE" "set -e
        chmod 755 $NODE_DIR/wasm-direct-npu $NODE_DIR/polytime-npu-claim
        mkdir -p $NODE_DIR/vm/modules $NODE_DIR/fxb-cache
        [ -r $NODE_DIR/vm/vmlinuz-$NPU_KERNEL_RELEASE ] || cp $NPU_KERNEL_STAGE/vmlinuz-$NPU_KERNEL_RELEASE $NODE_DIR/vm/
        for name in netfs 9pnet 9pnet_virtio 9p; do
            [ -r $NODE_DIR/vm/modules/\$name.ko ] || cp $NPU_KERNEL_STAGE/modules/\$name.ko $NODE_DIR/vm/modules/
        done
        modinfo -F vermagic $NODE_DIR/furiosa_rngd.ko
        ls -la $NODE_DIR/wasm-direct-npu $NODE_DIR/furiosa_rngd.ko $NODE_DIR/npu-vm.sh $NODE_DIR/vm $NODE_DIR/vm/modules"
    ;;
viewer)
    shift
    exec "$VIEWER" play --wasm-direct "$WASM_DIRECT" --poly "$POLY" --iwad "$IWAD" "$@"
    ;;
node)
    shift
    # viewer-node/ holds this run's own runtime ($WASM_DIRECT) and guest copy beside $NODE_DIR/polydoom_guest.poly of play-stage.
    V="$NODE_DIR/viewer-node"
    ssh "$NODE" "mkdir -p $V/lib"
    scp -q "$VIEWER" "$WASM_DIRECT" "$POLY" "$IWAD" "$NODE:$V/"
    scp -q /lib/x86_64-linux-gnu/libvulkan.so.1 "$NODE:$V/lib/libvulkan.so.1"
    ssh "$NODE" "cd $V && rm -rf shots/node-run && LD_LIBRARY_PATH=$V/lib \
        ./polydoom-viewer play --wasm-direct ./$(basename "$WASM_DIRECT") --poly ./polydoom_guest.poly \
        --iwad ./$(basename "$IWAD") --args '${*:--warp 1 1 -polydoom-tics 350}' --headless --scale 3 \
        --run-dir $V/run-node --shot-dir $V/shots/node-run --shot-every 70"
    mkdir -p "$SHOTS/node"
    scp -q -r "$NODE:$V/shots/node-run" "$SHOTS/node/"
    ls "$SHOTS/node/node-run"
    ;;
rngd-compile)
    # options: --linear-mib N --text-budget B --entry NAME
    shift
    cargo_release "" "$TARGET" -p polydoom-rngd-compile
    "$TARGET/release/polydoom-rngd-compile" "$POLY" --out "${RNGD_OUT:-/mnt/build/polydoom/rngd}" "$@"
    ;;
rngd-emulate)
    # extra options pass through: --split, --memory device, --frames N, --no-count, --run-dir RUN ...
    shift
    cargo_release "" "$TARGET" -p polydoom-rngd
    mkdir -p "$SHOTS/rngd-emulate"
    "$TARGET/release/polydoom-rngd" --backend emulate --poly "$POLY" --iwad "$IWAD" \
        --args "${RNGD_ARGS:--warp 1 1}" --tics "${RNGD_TICS:-40}" --fast \
        --png "$SHOTS/rngd-emulate" --png-every 10 "$@"
    ;;
rngd-stage)
    # stages files over scp only; serve runs on the node once a card lock is free.
    shift
    cargo_release "" "$TARGET" -p polydoom-rngd
    env POLY="$POLY" WASM_DIRECT="$WASM_DIRECT" "$HERE/rngd-device/vm/run-polydoom-rngd-vm.sh" stage
    ;;
rngd-watch)
    # NPU frames of a serve run on this X11 screen (log in with ssh -Y -C)
    shift
    exec ssh -Y -C "$NODE" "${POLYDOOM_RNGD_ROOT:-/mnt/build/polydoom-rngd-vm}/run-polydoom-rngd-vm.sh" watch
    ;;
x11)
    # ./polydoom.sh x11 local|node: CPU guest + GPU viewer window on an X11 screen, X11 keys, root captures
    shift
    exec "$HERE/x11/${1:-local}.sh" "${@:2}"
    ;;
*)
    sed -n '2,41p' "$0"
    ;;
esac
