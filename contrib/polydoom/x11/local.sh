#!/usr/bin/env bash
# polydoom on an X11 screen of this workstation.
#
#   CPU: wasm-direct runs the polyasm32 guest (DOOM game logic and software renderer).
#   GPU: polydoom-viewer draws each 8-bit frame with its wgpu palette shader into a winit X11 window.
#   Keys: xdotool sends real X11 key events (X server input extension) -> winit -> viewer -> RUN/input -> guest.
#
#   contrib/polydoom/x11/local.sh        (or ./polydoom.sh x11 local)
#
# The script starts its own Xvfb (first free display from :57, 1280x1024x24) with openbox for
# window titles and an xterm running top for the guest and viewer processes, launches the viewer
# windowed at --scale 3 --aspect with "-warp 1 1", drives the keys and captures the whole X11
# root window at each step. The local GPU is Mesa lavapipe (software Vulkan on CPU cores).
#
# Output in $X11_SHOTS [/mnt/build/polydoom/shots/x11/local]:
#   NN-<step>.png        xwd -root capture with a caption strip (display, window, CPU pid, GPU adapter, gametic)
#   steps.txt            step, gametic, guest %cpu per capture
#   xwininfo-tree.txt    X11 window tree with the viewer window
#   viewer.log guest.log viewer lines and guest (wasm-direct) lines of the run
#   ps-wasm-direct.txt   ps -o pid,pcpu,rss,cmd of the guest and viewer processes
#
# Knobs: X11_DISPLAY_NUMBER [57] X11_SCREEN [1280x1024x24] X11_TICS [840] X11_WORK X11_TOOLS
#        POLYDOOM_TARGET WASM_DIRECT [/mnt/build/polydoom/bin/wasm-direct-fixed, pairs with the 09bf guest] IWAD
#        VK_ICD_FILENAMES [lavapipe]; WASM_DIRECT=.../wasm-direct-production gets POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=false
set -euo pipefail

TARGET="${POLYDOOM_TARGET:-/mnt/build/polydoom/target}"
WASM_DIRECT="${WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-fixed}"
case "$(basename "$WASM_DIRECT")" in wasm-direct-production) export POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=false ;; esac
IWAD="${IWAD:-/mnt/build/polydoom/wad/doom1.wad}"
POLY="$TARGET/polyasm32-unknown-unknown/release/polydoom_guest.poly"
VIEWER="$TARGET/release/polydoom-viewer"
OUT="${X11_SHOTS:-/mnt/build/polydoom/shots/x11/local}"
WORK="${X11_WORK:-/mnt/build/polydoom/scratch/x11_local}"
TOOLS="${X11_TOOLS:-/mnt/build/polydoom/x11-tools}"
SCREEN="${X11_SCREEN:-1280x1024x24}"
TICS="${X11_TICS:-840}"
export VK_ICD_FILENAMES="${VK_ICD_FILENAMES:-/usr/share/vulkan/icd.d/lvp_icd.json}"
RUN_DIR="$WORK/run"
WIDTH="${SCREEN%%x*}"

# xdotool: system copy when present, otherwise .debs unpacked under $TOOLS (user space).
XDO="$(command -v xdotool || echo "$TOOLS/root/usr/bin/xdotool")"
if [ ! -x "$XDO" ]; then
    mkdir -p "$TOOLS/debs" "$TOOLS/root"
    (cd "$TOOLS/debs" && apt-get download xdotool libxdo3)
    for deb in "$TOOLS"/debs/*.deb; do dpkg -x "$deb" "$TOOLS/root"; done
fi
xdo() { LD_LIBRARY_PATH="$TOOLS/root/usr/lib/x86_64-linux-gnu" "$XDO" "$@"; }

N="${X11_DISPLAY_NUMBER:-57}"
while [ -e "/tmp/.X$N-lock" ] || [ -e "/tmp/.X11-unix/X$N" ]; do N=$((N + 1)); done
export DISPLAY=":$N"

mkdir -p "$OUT" "$WORK"
rm -rf "$RUN_DIR" "$OUT"/*.png "$OUT"/*.txt "$OUT"/*.log

PIDS=""
stop() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap stop EXIT INT TERM

Xvfb "$DISPLAY" -screen 0 "$SCREEN" -nolisten tcp >"$WORK/xvfb.log" 2>&1 &
PIDS="$!"
for _ in $(seq 100); do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
xdpyinfo | grep -E "^name of display|dimensions|depth of root" | tee "$OUT/xdpyinfo.txt"
xsetroot -solid '#1d2b3a'
openbox --sm-disable >"$WORK/openbox.log" 2>&1 &
PIDS="$! $PIDS"
sleep 0.5

"$VIEWER" play --wasm-direct "$WASM_DIRECT" --poly "$POLY" --iwad "$IWAD" \
    --args "-warp 1 1 -polydoom-tics $TICS" --run-dir "$RUN_DIR" --scale 3 --aspect \
    > >(cat >"$WORK/run.log") 2>&1 &
VIEWER_PID=$!
PIDS="$VIEWER_PID $PIDS"

WID=""
for _ in $(seq 300); do
    WID="$(xwininfo -root -tree | awk '/"polydoom \|/ && !w {w = $1} END {print w}')"
    [ -n "$WID" ] && break
    sleep 0.1
done
[ -n "$WID" ] || { cat "$WORK/run.log"; echo "x11: viewer window absent on $DISPLAY" >&2; exit 1; }
xwininfo -root -tree >"$OUT/xwininfo-tree.txt"
TITLE="$(xwininfo -id "$WID" | sed -n 's/^xwininfo: Window id: [^ ]* "\(.*\)"$/\1/p')"
ADAPTER="$(sed -n 's/^polydoom-viewer: window adapter //p' "$WORK/run.log" | head -1)"
GUEST_PID="$(sed -n 's/.*guest pid \([0-9]*\).*/\1/p' "$WORK/run.log" | head -1)"
echo "x11: $DISPLAY window $WID \"$TITLE\" guest pid $GUEST_PID viewer pid $VIEWER_PID"

xdo windowmove "$WID" 0 0 || true
xterm -fa 'DejaVu Sans Mono' -fs 9 -geometry 180x16+0+760 -T "top: CPU load of wasm-direct (guest) and polydoom-viewer" \
    -e top -d 1 -p "$GUEST_PID" -p "$VIEWER_PID" &
PIDS="$! $PIDS"
xdo search --sync --name '^top: CPU' >/dev/null
sleep 0.5
xdo windowactivate --sync "$WID" 2>/dev/null || xdo windowfocus --sync "$WID"
echo "x11: focus $(xdo getwindowfocus) (viewer window $((WID)))"

tic() { od -An -tu4 -j4 -N4 "$RUN_DIR/frame" | tr -d ' '; }
keys() { od -An -tu4 -N4 "$RUN_DIR/input" | tr -d ' '; }
wait_tic() { for _ in $(seq 400); do [ "$(tic)" -ge "$1" ] && return 0; sleep 0.05; done; }
shot() {
    local name="$1" label="$2" gametic pcpu events focus
    gametic="$(tic)"
    events="$(keys)"
    focus="$(printf '0x%x' "$(xdo getwindowfocus)")"
    pcpu="$(ps -o pcpu= -p "$GUEST_PID" | tr -d ' ')"
    xwd -root -display "$DISPLAY" | convert xwd:- png:"$WORK/$name.raw.png"
    convert "$WORK/$name.raw.png" \
        \( -size "${WIDTH}x" -background black -fill white -font DejaVu-Sans-Mono -pointsize 15 \
        caption:"X11 $DISPLAY (Xvfb $SCREEN) | window $WID \"polydoom\" | step: $label | gametic $gametic
X11 focus $focus | RUN/input key events written by the viewer: $events
CPU: wasm-direct polyasm32 pid $GUEST_PID (${pcpu}% cpu) runs the DOOM guest $(basename "$POLY")
GPU: $ADAPTER draws the palette shader (viewer pid $VIEWER_PID)" \) \
        -append "$OUT/$name.png"
    echo "$name gametic=$gametic input_events=$events focus=$focus guest_pcpu=$pcpu label=$label" | tee -a "$OUT/steps.txt"
}
hold() { xdo keydown "$1"; sleep "$2"; xdo keyup "$1"; }

wait_tic 70
shot 01-start "E1M1 start (-warp 1 1)"
xdo keydown Up
sleep 1.2
shot 02-forward "X11 key Up held"
sleep 0.8
xdo keyup Up
xdo keydown Control_L
sleep 0.15
shot 03-fire "X11 key Control_L (fire)"
sleep 0.3
xdo keyup Control_L
hold Right 0.6
sleep 0.3
shot 04-turn "X11 key Right 0.6 s"
hold Up 1
hold space 0.2
sleep 0.6
shot 05-use "X11 key Up 1 s + space (use)"
hold Escape 0.1
sleep 0.8
shot 06-menu "X11 key Escape (menu)"
hold Escape 0.1
sleep 0.8
shot 07-resume "X11 key Escape (menu closed)"
ps -o pid,pcpu,rss,cmd -p "$GUEST_PID" -p "$VIEWER_PID" | tee "$OUT/ps-wasm-direct.txt"

for _ in $(seq 600); do kill -0 "$VIEWER_PID" 2>/dev/null || break; sleep 0.1; done
wait "$VIEWER_PID" || true
grep -v '^polydoom-viewer' "$WORK/run.log" >"$OUT/guest.log" || true
grep '^polydoom-viewer' "$WORK/run.log" >"$OUT/viewer.log" || true
tail -3 "$OUT/viewer.log"
ls "$OUT"
