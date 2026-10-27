#!/usr/bin/env bash
# polydoom play: DOOM on your own screen over X11, run as `wasm-direct run`.
#
#   ssh -Y -C <host> <dir>/play.sh [--wad doom1|freedoom1|freedoom2|<path>] [--warp E M | --warp M]
#       [--skill N] [--scale N] [--fps N] [--aspect] [--mouse] [-- extra doom args]
#
# The game process is exactly
#   wasm-direct-production run --namespace polydoom --name play polydoom_guest.poly
# (default eDMA kind io-uring) started with exec in a fresh run directory under /tmp. Its standard input carries
# -display $DISPLAY -xauth ${XAUTHORITY:-$HOME/.Xauthority}; the guest connects to the forwarded X server (ssh -Y: localhost:10.0 = TCP 6010),
# opens a window "polydoom (wasm-direct run)" and reads the keyboard and the mouse from it.
#
# Runtime: wasm-direct-production = current tree, machine-host AOT lane (polydoom.sh runtime): the runtime emits the
# guest into the shared object the AOT lane loads. The guest is the polyasm-stage1-llvm (llvm) build of guest/
# (polydoom.sh play-build).
# Host paths: next to this script when it sits in a staged directory with wasm-direct-production
# and polydoom_guest.poly (polydoom.sh play-stage: the NPU node /mnt/build/polydoom), the workstation build tree otherwise.
# Store: -polydoom-store POLYDOOM_SAVES, one persistent wasm-direct-fs store per user, keeps the guest's files: the IWAD it
# imports from the run directory, F2 saves (guest/src/consts.rs SAVE_DIR) that load with F3 in the next session, and demos.
# The run directory links .savegame to the same directory, so savegames kept there as plain files come in on first load.
# Knobs: WASM_DIRECT, POLY, WAD_DIR, POLYDOOM_PLAY_TMP [/tmp], POLYDOOM_SAVES [/mnt/build/polydoom/saves/$USER].
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -x "$HERE/wasm-direct-production" ] && [ -f "$HERE/polydoom_guest.poly" ]; then
    WASM_DIRECT="${WASM_DIRECT:-$HERE/wasm-direct-production}"
    POLY="${POLY:-$HERE/polydoom_guest.poly}"
    WAD_DIR="${WAD_DIR:-$HERE}"
    SAVES_ROOT="$HERE/saves"
else
    WASM_DIRECT="${WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-production}"
    POLY="${POLY:-/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly}"
    WAD_DIR="${WAD_DIR:-/mnt/build/polydoom/wad}"
    SAVES_ROOT=/mnt/build/polydoom/saves
fi
SAVES="${POLYDOOM_SAVES:-$SAVES_ROOT/$(id -un)}"

usage() {
    sed -n '4,5p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

WAD=doom1
WARP=()
SKILL=()
SCALE=2
FPS=35
FLAGS=()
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

# The guest reads its display, its Xauthority file and its store from standard input.
X11_ARGS="-display $DISPLAY -xauth ${XAUTHORITY:-$HOME/.Xauthority}"

TMP_ROOT="${POLYDOOM_PLAY_TMP:-/tmp}/polydoom-play-$(id -un)"
mkdir -p "$TMP_ROOT"
find "$TMP_ROOT" -mindepth 1 -maxdepth 1 -type d -mtime +1 -exec rm -rf {} + 2>/dev/null || true
RUN="$(mktemp -d "$TMP_ROOT/run.XXXXXX")"
ln -s "$IWAD" "$RUN/$(basename "$IWAD")"
mkdir -p "$SAVES"
ln -s "$SAVES" "$RUN/.savegame"
ARGS="$(echo "-iwad $(basename "$IWAD") ${WARP[*]} ${SKILL[*]} $X11_ARGS -polydoom-store $SAVES -polydoom-scale $SCALE \
-polydoom-fps $FPS ${FLAGS[*]} ${EXTRA[*]}" | tr -s ' ')"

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
saves   $SAVES ($(find "$SAVES" -name 'doomsav*.dsg*' 2>/dev/null | sed 's|.*/||; s|[.]parquet$||' | sort -u | wc -l) of 8 slots filled)
args    $ARGS
exec    $WASM_DIRECT run --namespace polydoom --name play $POLY <<<"\$ARGS"
EOF

cd "$RUN"
exec "$WASM_DIRECT" run --namespace polydoom --name play "$POLY" <<<"$ARGS"
