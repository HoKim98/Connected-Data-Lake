#!/usr/bin/env bash
# polydoom on a real X11 screen of the NPU node, driven from the workstation.
#
#   CPU: wasm-direct runs the polyasm32 guest (DOOM game logic and software renderer) on the node CPU.
#   GPU: polydoom-viewer draws each 8-bit frame with its wgpu palette shader through the NVIDIA
#        Vulkan ICD into a winit X11 window on an X.Org screen owned by nvidia_drv (RTX PRO 6000).
#   Keys: xdotool sends X11 key events -> winit -> viewer -> RUN/input -> guest.
#
#   contrib/polydoom/x11/node.sh           route B: X.Org 21.1 + nvidia_drv.so on one RTX GPU (default)
#   contrib/polydoom/x11/node.sh xvfb      route A: Xvfb + NVIDIA Vulkan ICD (records what the driver prints)
#
# The node keeps its system untouched: "apt-get download" + "dpkg -x" put Xorg, Xvfb, xkbcomp,
# xkb-data, xwd, xdotool and the Vulkan loader under $NODE_DIR/x11/root. The X servers run from
# copies in $NODE_DIR/x11/bin whose built-in xkbcomp directory reads "./xk/bin" (relative to
# $NODE_DIR/x11, a link to the unpacked /usr/bin). X.Org opens /dev/tty0, so route B starts it with
# "sudo -n" and a private -config/-logfile, -sharevts -novtswitch, an empty input device list, -nolisten tcp.
# A trap stops the viewer, the guest and the X server.
#
# Output in $X11_SHOTS/<route> [/mnt/build/polydoom/shots/x11/node/<nvidia|xvfb>]:
#   NN-<step>.png       xwd -root capture with a caption strip (X server, GPU adapter, CPU pid/%CPU, gametic)
#   steps.txt           step, seq, gametic, guest and viewer %CPU per capture
#   nvidia-smi.txt      nvidia-smi taken while the window runs (Xorg and polydoom-viewer on the GPU)
#   xorg-nvidia.txt     X.Org log lines naming the NVIDIA driver, GPU and mode; xorg.log is the full log
#   viewer.log          viewer + guest output of the run
#
# Knobs: NODE [furiosa-npu-sandbox] NODE_DIR [/mnt/build/polydoom] X11_DISPLAY_NUMBER [92]
#        X11_GPU_INDEX [0] X11_TICS [840] X11_WARP ["1 1"] X11_SHOTS POLYDOOM_TARGET IWAD
#        WASM_DIRECT [/mnt/build/polydoom/bin/wasm-direct-fixed, pairs with the 09bf guest; wasm-direct-production runs with POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=false]
set -euo pipefail

ROUTE="${1:-nvidia}"
TARGET="${POLYDOOM_TARGET:-/mnt/build/polydoom/target}"
WASM_DIRECT="${WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-fixed}"
IWAD="${IWAD:-/mnt/build/polydoom/wad/doom1.wad}"
POLY="$TARGET/polyasm32-unknown-unknown/release/polydoom_guest.poly"
VIEWER="$TARGET/release/polydoom-viewer"
NODE="${NODE:-furiosa-npu-sandbox}"
NODE_DIR="${NODE_DIR:-/mnt/build/polydoom}"
OUT="${X11_SHOTS:-/mnt/build/polydoom/shots/x11/node}/$ROUTE"
X="$NODE_DIR/x11"

case "$ROUTE" in
nvidia | xvfb) ;;
*) sed -n '2,28p' "$0"; exit 2 ;;
esac

# 1. stage binaries, guest and WAD on the node
ssh "$NODE" "mkdir -p $X/stage"
scp -q "$VIEWER" "$WASM_DIRECT" "$POLY" "$IWAD" "$NODE:$X/stage/"

# 2. the node-side procedure
ssh "$NODE" "cat > $X/node-run.sh" <<'REMOTE'
set -euo pipefail
X="$NODE_DIR/x11"; R="$X/root"; S="$X/stage"; O="$X/out-$ROUTE"
LIBS="$R/usr/lib/x86_64-linux-gnu"
PKGS="xvfb xserver-xorg-core xserver-common x11-xkb-utils xkb-data libxfont2 libfontenc1 libxcvt0
      libxshmfence1 libxkbfile1 libpciaccess0 x11-apps xdotool libxdo3 libxtst6 libxinerama1 libepoxy0
      libxi6 libxmu6 libxt6t64 libxrender1 libxfixes3 libxrandr2 libsm6 libice6 libxcursor1 libxaw7
      libxpm4 libxft2 libxcb-shm0 libvulkan1 libx11-xcb1 libxcb-randr0 libxcb-xfixes0 libxcb-present0
      libxcb-dri3-0 libxcb-sync1 libxcb-xkb1 libxkbcommon-x11-0"
mkdir -p "$X/debs" "$R" "$X/bin" "$X/xk" "$X/conf"
if [ ! -x "$R/usr/bin/xdotool" ] || [ ! -e "$LIBS/libpciaccess.so.0" ] || [ ! -e "$LIBS/libvulkan.so.1" ]; then
    (cd "$X/debs" && apt-get download $PKGS)
    for deb in "$X"/debs/*.deb; do dpkg -x "$deb" "$R"; done
fi
# X servers from the unpacked packages: xkbcomp lives at $X/xk/bin (the server runs with cwd $X).
python3 - "$R" "$X/bin" <<'PY'
import sys
root, out = sys.argv[1], sys.argv[2]
for src, name in (("usr/bin/Xvfb", "Xvfb"), ("usr/lib/xorg/Xorg", "Xorg")):
    data = open(f"{root}/{src}", "rb").read()
    open(f"{out}/{name}", "wb").write(data.replace(b"\0/usr/bin\0", b"\0./xk/bin\0"))
PY
chmod +x "$X/bin/Xvfb" "$X/bin/Xorg"
ln -sfn ../root/usr/bin "$X/xk/bin"
xdo() { LD_LIBRARY_PATH="$LIBS" "$R/usr/bin/xdotool" "$@"; }
case "$WD_NAME" in wasm-direct-production) export POLYTIME_MACHINE_NATIVE_RESIDENT_BANK=false ;; esac

N="$X11_DISPLAY_NUMBER"
while [ -e "/tmp/.X$N-lock" ] || [ -e "/tmp/.X11-unix/X$N" ]; do N=$((N + 1)); done
export DISPLAY=":$N"
rm -rf "$O"; mkdir -p "$O"

XPID=""; VPID=""; GPID=""
stop() {
    [ -n "$GPID" ] && kill "$GPID" 2>/dev/null || true
    [ -n "$VPID" ] && kill "$VPID" 2>/dev/null || true
    if [ -n "$XPID" ]; then kill "$XPID" 2>/dev/null || sudo -n kill "$XPID" 2>/dev/null || true; fi
    for _ in $(seq 50); do [ -e "/tmp/.X$N-lock" ] || break; sleep 0.1; done
}
trap stop EXIT INT TERM

cd "$X"
if [ "$ROUTE" = nvidia ]; then
    IFS=':.' read -r _ BUS DEV FN <<<"$(nvidia-smi -i "$X11_GPU_INDEX" --query-gpu=pci.bus_id --format=csv,noheader)"
    BUSID="PCI:$((16#$BUS)):$((16#$DEV)):$FN"
    cat >"$X/conf/xorg-nvidia.conf" <<CONF
Section "ServerFlags"
    Option "AutoAddDevices" "false"
    Option "AutoEnableDevices" "false"
    Option "AutoAddGPU" "false"
    Option "AutoBindGPU" "false"
    Option "DontVTSwitch" "true"
    Option "BlankTime" "0"
    Option "StandbyTime" "0"
    Option "SuspendTime" "0"
    Option "OffTime" "0"
EndSection
Section "ServerLayout"
    Identifier "polydoom"
    Screen 0 "polydoom-screen"
EndSection
Section "Module"
    Load "glx"
EndSection
Section "Device"
    Identifier "polydoom-gpu"
    Driver "nvidia"
    BusID "$BUSID"
    Option "AllowEmptyInitialConfiguration" "True"
    Option "ProbeAllGpus" "False"
EndSection
Section "Screen"
    Identifier "polydoom-screen"
    Device "polydoom-gpu"
    DefaultDepth 24
    SubSection "Display"
        Depth 24
        Virtual 1280 1024
        Modes "1280x1024"
    EndSubSection
EndSection
CONF
    sudo -n env LD_LIBRARY_PATH="$LIBS" ./bin/Xorg "$DISPLAY" -config "$X/conf/xorg-nvidia.conf" \
        -modulepath "$R/usr/lib/xorg/modules,/usr/lib/xorg/modules" -xkbdir "$R/usr/share/X11/xkb" \
        -logfile "$O/xorg.log" -novtswitch -sharevts -nolisten tcp -noreset \
        </dev/null >"$O/xorg.out" 2>&1 &
    SERVER="X.Org $DISPLAY nvidia_drv on $BUSID (GPU $X11_GPU_INDEX) 1280x1024"
else
    LD_LIBRARY_PATH="$LIBS" ./bin/Xvfb "$DISPLAY" -screen 0 1280x1024x24 -nolisten tcp \
        -xkbdir "$R/usr/share/X11/xkb" </dev/null >"$O/xorg.out" 2>&1 &
    XPID=$!
    SERVER="Xvfb $DISPLAY 1280x1024x24 (CPU framebuffer)"
fi
for _ in $(seq 100); do xdo getdisplaygeometry >/dev/null 2>&1 && break; sleep 0.2; done
[ -n "$XPID" ] || XPID="$(tr -d ' ' <"/tmp/.X$N-lock")"
echo "x11: $SERVER pid $XPID geometry $(xdo getdisplaygeometry)"
# X.Org without an input driver starts with XKB rules "base" (xfree86 keycodes, Up = 98); winit reads
# evdev keycodes (Up = 111), so the core keyboard switches to the evdev rules before any key event.
LD_LIBRARY_PATH="$LIBS" "$R/usr/bin/setxkbmap" -rules evdev -model pc105 -layout us -I"$R/usr/share/X11/xkb"
echo "x11: xkb $(LD_LIBRARY_PATH="$LIBS" "$R/usr/bin/setxkbmap" -query | tr -s ' \n' ' ')"
if [ "$ROUTE" = nvidia ]; then
    grep -v -E 'per-head max|supported \(2560' "$O/xorg.log" |
        grep -E 'LoadModule: "nvidia"|nvidia_drv.so|NVIDIA dlloader|NVIDIA GLX Module|NVIDIA GPU|GB202|at PCI|NVIDIA VGX|Virtual screen size|Setting mode|NV-GLX|DRI2\] Setup|X.Org X Server [0-9]' \
        >"$O/xorg-nvidia.txt" || true
    cat "$O/xorg-nvidia.txt"
fi

cd "$O"
env LD_LIBRARY_PATH="$LIBS" VK_ICD_FILENAMES=/etc/vulkan/icd.d/nvidia_icd.json \
    "$S/polydoom-viewer" play --wasm-direct "$S/$WD_NAME" --poly "$S/polydoom_guest.poly" \
    --iwad "$S/$IWAD_NAME" --args "-warp $X11_WARP -polydoom-tics $X11_TICS" --run-dir "$O/run" \
    --scale 3 --aspect </dev/null > >(cat >"$O/viewer.log") 2>&1 &
VPID=$!

WID=""
for _ in $(seq 150); do
    WID="$(xdo search --onlyvisible --name '^polydoom' 2>/dev/null | head -1)" || true
    [ -n "$WID" ] && grep -q 'window adapter' "$O/viewer.log" && sleep 1 && kill -0 "$VPID" 2>/dev/null && break
    kill -0 "$VPID" 2>/dev/null || { WID=""; break; }
    sleep 0.2
done
GPID="$(sed -n 's/.*guest pid \([0-9]*\).*/\1/p' "$O/viewer.log" | head -1)"
if [ -z "$WID" ]; then
    wait "$VPID" && RC=0 || RC=$?
    echo "x11: viewer exit status $RC on $SERVER, window absent; viewer output:"
    grep -E '^polydoom-viewer|Xlib|VK_|rror|panic' "$O/viewer.log" || true
    LD_LIBRARY_PATH="$LIBS" "$R/usr/bin/xwd" -root -silent -out "$O/01-after-exit.xwd"
    echo "01-after-exit|viewer exit status $RC||" >"$O/steps.txt"
    printf '%s\n%s\n' "$SERVER" "viewer exit status $RC" >"$O/header.txt"
    exit 0
fi
ADAPTER="$(sed -n 's/^polydoom-viewer: window adapter //p' "$O/viewer.log" | head -1)"
echo "x11: window $WID guest pid $GPID viewer pid $VPID adapter $ADAPTER"
printf '%s\n%s\n' "$SERVER" "$ADAPTER" >"$O/header.txt"
xdo mousemove 480 360
xdo windowfocus --sync "$WID" || true

tic() { od -An -tu4 -j4 -N4 "$O/run/frame" | tr -d ' '; }
seqno() { od -An -tu4 -N4 "$O/run/frame" | tr -d ' '; }
wait_tic() { for _ in $(seq 400); do [ "$(tic)" -ge "$1" ] && return 0; sleep 0.05; done; }
shot() {
    local name="$1" label="$2" gametic seq gcpu vcpu
    LD_LIBRARY_PATH="$LIBS" "$R/usr/bin/xwd" -root -silent -out "$O/$name.xwd"
    gametic="$(tic)"; seq="$(seqno)"
    gcpu="$(ps -o pcpu= -p "$GPID" | tr -d ' ')"
    vcpu="$(ps -o pcpu= -p "$VPID" | tr -d ' ')"
    echo "$name|$label|$seq|$gametic|$GPID|$gcpu|$VPID|$vcpu" | tee -a "$O/steps.txt"
}
hold() { xdo keydown "$1"; sleep "$2"; xdo keyup "$1"; }

wait_tic 70
shot 01-start "E1M1 start (-warp $X11_WARP)"
xdo keydown Up
sleep 1.2
shot 02-forward "X11 key Up held"
sleep 0.6
xdo keyup Up
xdo keydown Control_L
sleep 0.15
shot 03-fire "X11 key Control_L (fire)"
sleep 0.4
xdo keyup Control_L
hold Right 0.6
sleep 0.3
shot 04-turn "X11 key Right 0.6 s"
{ nvidia-smi; nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv; } >"$O/nvidia-smi.txt" 2>&1
grep -E 'Xorg|polydoom|Xvfb' "$O/nvidia-smi.txt" || true
hold Escape 0.1
sleep 0.8
shot 05-menu "X11 key Escape (menu)"
hold Escape 0.1
sleep 0.8
shot 06-resume "X11 key Escape (menu closed)"
ps -o pid,pcpu,rss,etimes,cmd -p "$GPID" -p "$VPID" >"$O/ps.txt" || true

for _ in $(seq 900); do kill -0 "$VPID" 2>/dev/null || break; sleep 0.1; done
wait "$VPID" || true
VPID=""; GPID=""
grep -E '^polydoom' "$O/viewer.log" | tail -4
REMOTE

ssh "$NODE" "env NODE_DIR=$NODE_DIR ROUTE=$ROUTE IWAD_NAME=$(basename "$IWAD") WD_NAME=$(basename "$WASM_DIRECT") \
    X11_DISPLAY_NUMBER=${X11_DISPLAY_NUMBER:-92} X11_GPU_INDEX=${X11_GPU_INDEX:-0} \
    X11_TICS=${X11_TICS:-840} X11_WARP='${X11_WARP:-1 1}' bash $X/node-run.sh"

# 3. fetch and caption
mkdir -p "$OUT"
rm -f "$OUT"/*.png "$OUT"/*.txt "$OUT"/*.log
scp -q "$NODE:$X/out-$ROUTE/*.xwd" "$NODE:$X/out-$ROUTE/*.txt" "$NODE:$X/out-$ROUTE/*.log" "$OUT/"
SERVER="$(sed -n 1p "$OUT/header.txt")"
ADAPTER="$(sed -n 2p "$OUT/header.txt")"
while IFS='|' read -r name label seq gametic gpid gcpu vpid vcpu; do
    convert "xwd:$OUT/$name.xwd" \
        \( -size 1280x -background black -fill white -font DejaVu-Sans-Mono -pointsize 15 \
        caption:"X11 $SERVER | node $NODE | step: $label
GPU: $ADAPTER | viewer pid $vpid (${vcpu}% cpu) draws the palette shader into window \"polydoom\"
CPU: wasm-direct polyasm32 pid $gpid (${gcpu}% cpu) runs the DOOM guest polydoom_guest.poly
frame seq $seq gametic $gametic | xdotool key events -> winit -> RUN/input" \) \
        -append "png:$OUT/$name.png"
    rm -f "$OUT/$name.xwd"
done <"$OUT/steps.txt"
ls "$OUT"
