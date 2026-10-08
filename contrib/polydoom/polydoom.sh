#!/usr/bin/env bash
# polydoom commands: builds, the CPU run, ssh -Y play and its node staging, the GPU viewer.
#
#   ./polydoom.sh build                       guest .poly (play-build) + viewer (x86_64)
#   ./polydoom.sh play-build                  guest .poly (polyasm-stage1-current, cranelift) = $PLAY_POLY = $POLY
#   ./polydoom.sh runtime                     $WASM_DIRECT: wasm-direct with the polytime machine-host AOT lane
#   ./polydoom.sh cpu [doom args...]          guest on wasm-direct alone, last frame to PNG
#   ./polydoom.sh play [play.sh options...]   DOOM on your X11 screen (ssh -Y): wasm-direct run alone, see play.sh
#   ./polydoom.sh play-stage                  play.sh, $WASM_DIRECT, $PLAY_POLY and the WADs to $NODE:$NODE_DIR
#   ./polydoom.sh viewer [viewer options...]  GPU viewer spawns the guest (file protocol)
#
# Environment knobs (defaults in brackets):
#   POLYDOOM_TARGET [/mnt/build/polydoom/target]                  cargo target dir of the x86_64 tools and the runtime
#   WASM_DIRECT [/mnt/build/polydoom/bin/wasm-direct-production]  the runtime, staged as wasm-direct-production
#   POLYDOOM_PLAY_TARGET [/mnt/build/polydoom/target-play]        cargo target dir for `play-build`
#   PLAY_POLY [$POLYDOOM_PLAY_TARGET/.../polydoom_guest.poly]     guest (play-build output), staged as polydoom_guest.poly
#   IWAD [/mnt/build/polydoom/wad/doom1.wad]                      IWAD for `cpu`, `viewer` and `play-stage`
#   POLY [$PLAY_POLY]                                             guest for `cpu` and `viewer`
#   RUN [/mnt/build/polydoom/run]                                 run directory for `cpu`
#   SHOTS [/mnt/build/polydoom/shots]                             PNG output
#   NODE [furiosa-npu-sandbox]                                    ssh host of `play-stage`
#   NODE_DIR [/mnt/build/polydoom]                                node directory of `play-stage`
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TARGET="${POLYDOOM_TARGET:-/mnt/build/polydoom/target}"
WASM_DIRECT="${WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-production}"
PLAY_TARGET="${POLYDOOM_PLAY_TARGET:-/mnt/build/polydoom/target-play}"
PLAY_POLY="${PLAY_POLY:-$PLAY_TARGET/polyasm32-unknown-unknown/release/polydoom_guest.poly}"
IWAD="${IWAD:-/mnt/build/polydoom/wad/doom1.wad}"
RUN="${RUN:-/mnt/build/polydoom/run}"
SHOTS="${SHOTS:-/mnt/build/polydoom/shots}"
NODE="${NODE:-furiosa-npu-sandbox}"
NODE_DIR="${NODE_DIR:-/mnt/build/polydoom}"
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

# polyasm32 guest with the polyasm-stage1-current toolchain (cranelift, core/alloc rebuilt) into $PLAY_TARGET.
build_guest() {
    (export CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift
        cargo_release +polyasm-stage1-current "$PLAY_TARGET" --lib -p polydoom-guest \
            --target polyasm32-unknown-unknown -Zbuild-std=core,alloc)
}

case "${1:-}" in
build)
    build_guest
    cargo_release "" "$TARGET" -p polydoom-viewer
    ls -la "$PLAY_POLY" "$VIEWER"
    ;;
play-build)
    # The four NPU entries keep their marker calls (guest/src/lib.rs boot_marked, frame_marked, tic_marked, render_marked).
    build_guest
    ls -la "$PLAY_POLY"
    ;;
runtime)
    (cd "$ROOT" && cargo build --profile production --manifest-path "$ROOT/Cargo.toml" --target-dir "$TARGET" \
        -p wasm-direct --no-default-features --features dylib-polytime,machine-targets,runtime-interpreter,runtime-jit)
    mkdir -p "$(dirname "$WASM_DIRECT")"
    cp --remove-destination "$TARGET/production/wasm-direct" "$WASM_DIRECT"
    ls -la "$WASM_DIRECT"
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
    scp -q "$HERE/play.sh" "$IWAD" \
        /mnt/build/polydoom/wad/freedoom-0.13.0/freedoom1.wad /mnt/build/polydoom/wad/freedoom-0.13.0/freedoom2.wad \
        "$NODE:$NODE_DIR/"
    scp -q "$PLAY_POLY" "$NODE:$NODE_DIR/polydoom_guest.poly"
    scp -q "$WASM_DIRECT" "$NODE:$NODE_DIR/wasm-direct-production"
    ssh "$NODE" "chmod +x $NODE_DIR/play.sh $NODE_DIR/wasm-direct-production \
        && ls -la $NODE_DIR/play.sh $NODE_DIR/wasm-direct-production $NODE_DIR/polydoom_guest.poly $NODE_DIR/*.wad"
    ;;
viewer)
    shift
    exec "$VIEWER" play --wasm-direct "$WASM_DIRECT" --poly "$POLY" --iwad "$IWAD" "$@"
    ;;
*)
    sed -n '2,22p' "$0"
    ;;
esac
