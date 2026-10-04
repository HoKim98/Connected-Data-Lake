#!/usr/bin/env bash
# polydoom play: DOOM on your own screen over X11, run as `wasm-direct run`.
#
#   ssh -Y -C <host> <dir>/play.sh [--wad doom1|freedoom1|freedoom2|<path>] [--warp E M | --warp M]
#       [--skill N] [--scale N] [--fps N] [--aspect] [--mouse] [--npu emulate|device] [-- extra doom args]
#
# The game process is exactly
#   POLYTIME_EMITTER=llvm wasm-direct-llvm run --namespace polydoom --name play polydoom_guest.poly
# (default eDMA kind io-uring) started with exec in a fresh run directory under /tmp. RUN/polydoom.args carries
# -display $DISPLAY -xauth ${XAUTHORITY:-$HOME/.Xauthority}; the guest connects to the forwarded X server (ssh -Y: localhost:10.0 = TCP 6010),
# opens a window "polydoom (wasm-direct run)" and reads the keyboard and the mouse from it.
# --npu emulate|device runs the same game on wasm-direct-npu, the npu build of the runtime, whose AOT lane offloads
# the guest's NPU-marked entries: emulate on this host (PE emulator inside the runtime, the same X11 window), device
# inside the VM of a polylogy card lease on the NPU node (npu-vm.sh serve) with the guest's watch mode as the
# window; play-npu.sh holds that path.
#
# Runtime: wasm-direct-llvm = current tree + the LLVM AOT emitter (contrib/polytime-llvm-aot, cargo feature
# wasm-direct-dylib-polytime/llvm). POLYTIME_EMITTER=llvm, exported here, compiles the guest with LLVM 21 into the
# shared object the AOT lane loads (W1 1.10x, W2 1.05x the native executable in
# benchmarks/bench-llvmaot-recheck-20260930T015920, 35 frames/s at 1% cpu). The first run of a new .poly or a new
# runtime binary compiles in parallel parts in about 4.5 s (workstation) or 1.8 s (node) and stores the .so in
# POLYTIME_LLVM_AOT_CACHE; later runs load it in about a millisecond. The guest is the polyasm-stage1-current (cranelift) build of guest/ (polydoom.sh play-build).
# WASM_DIRECT=.../wasm-direct-production selects the machine-host AOT lane for the same guest.
# Host paths: next to this script when it sits in a staged directory with wasm-direct-llvm
# and polydoom_guest.poly (the NPU node: /mnt/build/polydoom), the workstation build tree otherwise.
# Saves: every run directory links .savegame (the engine's savegame directory, guest/src/lib.rs SAVE_DIR) to
# POLYDOOM_SAVES, one persistent directory per user, so F2 saves of one session load with F3 in the next.
# Knobs: WASM_DIRECT, POLY, WAD_DIR, POLYDOOM_PLAY_TMP [/tmp], POLYTIME_LLVM_AOT_CACHE [<host dir>/llvmaot-cache],
#   POLYDOOM_SAVES [/mnt/build/polydoom/saves/$USER].
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -x "$HERE/wasm-direct-llvm" ] && [ -f "$HERE/polydoom_guest.poly" ]; then
    WASM_DIRECT="${WASM_DIRECT:-$HERE/wasm-direct-llvm}"
    POLY="${POLY:-$HERE/polydoom_guest.poly}"
    WAD_DIR="${WAD_DIR:-$HERE}"
    AOT_CACHE="$HERE/llvmaot-cache"
    SAVES_ROOT="$HERE/saves"
else
    WASM_DIRECT="${WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-llvm}"
    POLY="${POLY:-/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly}"
    WAD_DIR="${WAD_DIR:-/mnt/build/polydoom/wad}"
    AOT_CACHE=/mnt/build/polydoom/llvmaot-cache
    SAVES_ROOT=/mnt/build/polydoom/saves
fi
SAVES="${POLYDOOM_SAVES:-$SAVES_ROOT/$(id -un)}"
case "$(basename "$WASM_DIRECT")" in
wasm-direct-llvm*)
    export POLYTIME_EMITTER=llvm
    export POLYTIME_LLVM_AOT_CACHE="${POLYTIME_LLVM_AOT_CACHE:-$AOT_CACHE}" ;;
esac

usage() {
    sed -n '4,5p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

WAD=doom1
WARP=()
SKILL=()
SCALE=2
FPS=35
FLAGS=()
NPU=""
EXTRA=()
while [ $# -gt 0 ]; do
    case "$1" in
    --wad) WAD="$2"; shift 2 ;;
    --warp)
        if [ $# -ge 3 ] && [[ "$3" =~ ^[0-9]+$ ]]; then WARP=(-warp "$2" "$3"); shift 3
        else WARP=(-warp "$2"); shift 2; fi ;;
    --skill) SKILL=(-skill "$2"); shift 2 ;;
    --scale) SCALE="$2"; shift 2 ;;
    --fps) FPS="$2"; shift 2 ;;
    --aspect) FLAGS+=(-polydoom-aspect); shift ;;
    --mouse) FLAGS+=(-polydoom-mouse); shift ;;
    --npu) NPU="$2"; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    --) shift; EXTRA=("$@"); break ;;
    *) echo "play.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$WAD" in
doom1 | freedoom1 | freedoom2)
    IWAD=""
    for candidate in "$WAD_DIR/$WAD.wad" "$WAD_DIR/freedoom-0.13.0/$WAD.wad"; do
        [ -f "$candidate" ] && { IWAD="$candidate"; break; }
    done ;;
*) IWAD="$WAD" ;;
esac
if [ -z "$IWAD" ] || [ ! -f "$IWAD" ]; then
    echo "play.sh: IWAD \"$WAD\" is absent (looked in $WAD_DIR)" >&2
    exit 1
fi
IWAD="$(realpath "$IWAD")"

if [ -z "${DISPLAY:-}" ]; then
    cat >&2 <<'EOF'
play.sh: DISPLAY is empty. DOOM draws its window on your PC through X11 forwarding; log in with
    ssh -Y -C <user>@<host>            (Linux, or macOS with XQuartz running)
    MobaXterm session with X11-forwarding on, or VcXsrv + "ssh -Y -C" (Windows)
and run play.sh from that session (DISPLAY then reads localhost:10.0).
EOF
    exit 1
fi

# The guest reads its display and Xauthority file from RUN/polydoom.args.
X11_ARGS="-display $DISPLAY -xauth ${XAUTHORITY:-$HOME/.Xauthority}"

[ -z "$NPU" ] || . "$HERE/play-npu.sh"

TMP_ROOT="${POLYDOOM_PLAY_TMP:-/tmp}/polydoom-play-$(id -un)"
mkdir -p "$TMP_ROOT"
find "$TMP_ROOT" -mindepth 1 -maxdepth 1 -type d -mtime +1 -exec rm -rf {} + 2>/dev/null || true
RUN="$(mktemp -d "$TMP_ROOT/run.XXXXXX")"
ln -s "$IWAD" "$RUN/$(basename "$IWAD")"
mkdir -p "$SAVES"
ln -s "$SAVES" "$RUN/.savegame"
echo "-iwad $(basename "$IWAD") ${WARP[*]} ${SKILL[*]} $X11_ARGS -polydoom-scale $SCALE -polydoom-fps $FPS ${FLAGS[*]} ${EXTRA[*]}" \
    | tr -s ' ' >"$RUN/polydoom.args"

cat <<EOF
polydoom on $(hostname): window "polydoom (wasm-direct run)" on DISPLAY $DISPLAY
  arrows      move / turn          Ctrl        fire            Space     use / open
  Shift       run (hold)           Alt+arrows  strafe          , .       strafe left / right
  1-7         weapons              Tab         automap         Esc       menu
  Enter       select               Y / N       answer prompts  Backspace menu back
  F1 help  F2 save  F3 load  F4 volume  F6 quicksave  F9 quickload  F10 quit  F11 gamma
  - =         screen size          Pause       pause           letters   cheats, save names
  mouse       left fire, right strafe, middle forward, drag to turn (--mouse: pointer motion alone turns)
  quit        F10 then Y, Esc > Quit Game > Y, or close the window
run dir $RUN
saves   $SAVES (RUN/.savegame, $(find "$SAVES" -maxdepth 1 -name 'doomsav*.dsg' | wc -l) of 8 slots filled)
args    $(cat "$RUN/polydoom.args")
exec    $WASM_DIRECT run --namespace polydoom --name play $POLY
lane    POLYTIME_EMITTER=${POLYTIME_EMITTER:-machine-host}${POLYTIME_LLVM_AOT_CACHE:+, LLVM AOT cache $POLYTIME_LLVM_AOT_CACHE (a new .poly or runtime compiles once: about 4.5 s on the workstation, 1.8 s on the node)}
EOF
[ -z "${POLYTIME_NPU:-}" ] ||
    echo "npu     POLYTIME_NPU=$POLYTIME_NPU, FXB cache $POLYTIME_FXB_CACHE (boot runs on the CPU; frames move to the NPU once compile, load and admission finish)"

cd "$RUN"
exec "$WASM_DIRECT" run --namespace polydoom --name play "$POLY"
