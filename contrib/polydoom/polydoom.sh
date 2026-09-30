#!/usr/bin/env bash
# polydoom convenience commands: builds, CPU and GPU runs, ssh -Y play, node staging, X11 screens, the RNGD path.
#
#   ./polydoom.sh build                      guest .poly (polyasm32) + viewer (x86_64)
#   ./polydoom.sh lean                       guest .poly with core/alloc rebuilt for panic=immediate-abort
#   ./polydoom.sh play-build                 play guest .poly (polyasm-stage1-current, cranelift) = $PLAY_POLY
#   ./polydoom.sh cpu [doom args...]         guest on wasm-direct alone, last frame to PNG
#   ./polydoom.sh play [play.sh options...]  DOOM on your X11 screen (ssh -Y): wasm-direct run alone, see play.sh
#   ./polydoom.sh play-stage                 play.sh + play-npu.sh, $PLAY_WASM_DIRECT, $PLAY_POLY and WADs to $NODE:$NODE_DIR,
#                                            then one LLVM AOT compile there fills $NODE_DIR/llvmaot-cache for play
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
#   WASM_DIRECT [/mnt/build/polydoom/bin/wasm-direct-fixed]   production binaries run with POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=false
#   PLAY_WASM_DIRECT [/mnt/build/polydoom/bin/wasm-direct-llvm]   play runtime (LLVM AOT lane, POLYTIME_EMITTER=llvm), staged as wasm-direct-llvm
#   POLYDOOM_PLAY_TARGET [/mnt/build/polydoom/target-play]   cargo target dir for `play-build`
#   PLAY_POLY [$POLYDOOM_PLAY_TARGET/.../polydoom_guest.poly]   play guest (play-build output), staged as polydoom_guest.poly
#   IWAD [/mnt/build/polydoom/wad/doom1.wad]
#   POLYDOOM_LEAN_TARGET [/mnt/build/polydoom/target-lean]   cargo target dir for `lean`
#   POLY [$POLYDOOM_TARGET/.../polydoom_guest.poly]  09bf guest for `cpu`, `viewer`, `node`, `rngd-compile`, `rngd-emulate`, `rngd-stage`
#   RUN [/mnt/build/polydoom/run]                  run directory for `cpu`
#   SHOTS [/mnt/build/polydoom/shots]              PNG output
#   RNGD_OUT [/mnt/build/polydoom/rngd]            rngd-compile output directory
#   NODE [furiosa-npu-sandbox]  NODE_DIR [/mnt/build/polydoom]
#   RNGD_ARGS [-warp 1 1]  RNGD_TICS [40]          DOOM arguments and tic limit for `rngd-emulate`
#   POLYDOOM_RNGD_ROOT [/mnt/build/polydoom-rngd-vm]  node root of `rngd-stage` (stage/, work/trace/), RNGD_MODULE [own r13 furiosa_rngd.ko]
#   RNGD_FIRMWARE_DIR [/mnt/build/polytime-npu-work/marker-direct-stage]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${POLYDOOM_TARGET:-/mnt/build/polydoom/target}"
WASM_DIRECT="${WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-fixed}"
case "$WASM_DIRECT" in *wasm-direct-production) export POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=false ;; esac
PLAY_WASM_DIRECT="${PLAY_WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-llvm}"
PLAY_TARGET="${POLYDOOM_PLAY_TARGET:-/mnt/build/polydoom/target-play}"
PLAY_POLY="${PLAY_POLY:-$PLAY_TARGET/polyasm32-unknown-unknown/release/polydoom_guest.poly}"
IWAD="${IWAD:-/mnt/build/polydoom/wad/doom1.wad}"
RUN="${RUN:-/mnt/build/polydoom/run}"
SHOTS="${SHOTS:-/mnt/build/polydoom/shots}"
NODE="${NODE:-furiosa-npu-sandbox}"
NODE_DIR="${NODE_DIR:-/mnt/build/polydoom}"
LEAN_TARGET="${POLYDOOM_LEAN_TARGET:-/mnt/build/polydoom/target-lean}"
POLY="${POLY:-$TARGET/polyasm32-unknown-unknown/release/polydoom_guest.poly}"
VIEWER="$TARGET/release/polydoom-viewer"

case "${1:-}" in
build)
    cd "$HERE"
    env CARGO_TARGET_DIR="$TARGET" \
        CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift' \
        cargo +polyasm-09bf-npuarch build --release --lib -p polydoom-guest \
        --target polyasm32-unknown-unknown
    env CARGO_TARGET_DIR="$TARGET" cargo build --release -p polydoom-viewer
    ls -la "$POLY" "$VIEWER"
    ;;
lean)
    cd "$HERE"
    env CARGO_TARGET_DIR="$LEAN_TARGET" \
        CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift -Zunstable-options -Cpanic=immediate-abort' \
        cargo +polyasm-09bf-npuarch build --release --lib -p polydoom-guest \
        --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
    ls -la "$LEAN_TARGET/polyasm32-unknown-unknown/release/polydoom_guest.poly"
    ;;
play-build)
    # The four NPU entries keep their marker calls (guest/src/lib.rs boot_marked, frame_marked, tic_marked, render_marked).
    cd "$HERE"
    env CARGO_TARGET_DIR="$PLAY_TARGET" \
        CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift' \
        cargo +polyasm-stage1-current build --release --lib -p polydoom-guest \
        --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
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
    ssh "$NODE" "mkdir -p $NODE_DIR"
    scp -q "$HERE/play.sh" "$HERE/play-npu.sh" "$IWAD" \
        /mnt/build/polydoom/wad/freedoom-0.13.0/freedoom1.wad /mnt/build/polydoom/wad/freedoom-0.13.0/freedoom2.wad \
        "$NODE:$NODE_DIR/"
    scp -q "$PLAY_POLY" "$NODE:$NODE_DIR/polydoom_guest.poly"
    scp -q "$PLAY_WASM_DIRECT" "$NODE:$NODE_DIR/wasm-direct-llvm"
    # The node compiles the .so for its own CPU once (cc links it, libgcc stands in for clang_rt builtins);
    # play.sh then loads it from $NODE_DIR/llvmaot-cache in about a millisecond.
    ssh "$NODE" "set -o pipefail; chmod +x $NODE_DIR/play.sh $NODE_DIR/wasm-direct-llvm && mkdir -p $NODE_DIR/llvmaot-cache/emit \
        && cd $NODE_DIR && POLYTIME_EMITTER=llvm POLYTIME_LLVM_AOT_CACHE=$NODE_DIR/llvmaot-cache \
        ./wasm-direct-llvm build --artifact-dir $NODE_DIR/llvmaot-cache/emit --emit so $NODE_DIR/polydoom_guest.poly 2>&1 | cat \
        && rm -rf $NODE_DIR/llvmaot-cache/emit \
        && ls -la $NODE_DIR/play.sh $NODE_DIR/wasm-direct-llvm $NODE_DIR/polydoom_guest.poly $NODE_DIR/*.wad $NODE_DIR/llvmaot-cache"
    ;;
viewer)
    shift
    exec "$VIEWER" play --wasm-direct "$WASM_DIRECT" --poly "$POLY" --iwad "$IWAD" "$@"
    ;;
node)
    shift
    # viewer-node/ keeps the 09bf guest apart from $NODE_DIR/polydoom_guest.poly, the play guest of play-stage.
    V="$NODE_DIR/viewer-node"
    ssh "$NODE" "mkdir -p $V/lib"
    scp -q "$VIEWER" "$WASM_DIRECT" "$POLY" "$IWAD" "$NODE:$V/"
    scp -q /lib/x86_64-linux-gnu/libvulkan.so.1 "$NODE:$V/lib/libvulkan.so.1"
    ssh "$NODE" "cd $V && rm -rf shots/node-run && LD_LIBRARY_PATH=$V/lib \
        ${POLYTIME_MACHINE_NATIVE_RESIDENT_BANK:+POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=$POLYTIME_MACHINE_NATIVE_RESIDENT_BANK} ./polydoom-viewer play --wasm-direct ./$(basename "$WASM_DIRECT") --poly ./polydoom_guest.poly \
        --iwad ./$(basename "$IWAD") --args '${*:--warp 1 1 -polydoom-tics 350}' --headless --scale 3 \
        --run-dir $V/run-node --shot-dir $V/shots/node-run --shot-every 70"
    mkdir -p "$SHOTS/node"
    scp -q -r "$NODE:$V/shots/node-run" "$SHOTS/node/"
    ls "$SHOTS/node/node-run"
    ;;
rngd-compile)
    # options: --linear-mib N --text-budget B --data-functions union|vtables|reached|all --no-compact --entry NAME|@CREATOR|+TARGET
    shift
    (cd "$HERE" && env CARGO_TARGET_DIR="$TARGET" cargo build --release -p polydoom-rngd-compile)
    "$TARGET/release/polydoom-rngd-compile" "$POLY" --out "${RNGD_OUT:-/mnt/build/polydoom/rngd}" "$@"
    ;;
rngd-emulate)
    # extra options pass through: --split, --memory device, --frames N, --no-count, --run-dir RUN ...
    shift
    (cd "$HERE" && env CARGO_TARGET_DIR="$TARGET" cargo build --release -p polydoom-rngd)
    mkdir -p "$SHOTS/rngd-emulate"
    "$TARGET/release/polydoom-rngd" --backend emulate --poly "$POLY" --iwad "$IWAD" \
        --args "${RNGD_ARGS:--warp 1 1}" --tics "${RNGD_TICS:-40}" --fast \
        --png "$SHOTS/rngd-emulate" --png-every 10 "$@"
    ;;
rngd-stage)
    # stages files over scp only; serve runs on the node once a card lock is free.
    shift
    (cd "$HERE" && env CARGO_TARGET_DIR="$TARGET" cargo build --release -p polydoom-rngd)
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
    sed -n '2,34p' "$0"
    ;;
esac
