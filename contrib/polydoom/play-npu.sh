# polydoom play --npu emulate|device: sourced by play.sh after its option parsing, IWAD lookup and DISPLAY check.
#
# The game is `wasm-direct run --namespace polydoom --name play` of the npu runtime build wasm-direct-npu
# (cargo features npu, PE emulator and LLVM AOT; default eDMA io-uring; polydoom.sh npu-build). Its AOT lane
# offloads the guest's NPU-marked entries (polydoom_boot/frame/tic/render) through the runtime's hinted offload,
# and POLYTIME_NPU picks the backend.
#
#   --npu emulate   this host: POLYTIME_NPU=emulate (PE emulator inside the runtime); the window is the guest's
#                   own X11 window, as in CPU play
#   --npu device    NPU node: sudo -n npu-vm.sh serve leases a card through polylogy and boots its VFIO VM, whose init runs the same command
#                   with POLYTIME_NPU=device and -polydoom-files in RUN on the VM's trace share; the window is the
#                   CPU runtime's `wasm-direct run` of the guest watch mode (-polydoom-watch RUN) on the node
#
# Runtime: $HERE/wasm-direct-npu in a staged directory (polydoom.sh npu-stage), /mnt/build/polydoom/bin/
# wasm-direct-npu on the workstation; the own furiosa_rngd.ko sits beside it. emulate caches FXB programs in
# POLYTIME_FXB_CACHE [<host dir>/fxb-cache], device in the VM work directory.
# The watch window ends on the RUN/frame end word (bytes 65032..65036, guest/src/protocol.rs), which serve
# writes as 0x200 | exit code once the VM ends.
# Knobs: NPU_WASM_DIRECT, POLYTIME_FXB_CACHE, POLYDOOM_NPU_VM_ROOT [/mnt/build/polydoom/vm],
#   POLYDOOM_NPU_RUN_SECONDS [3600] (device VM cap), POLYDOOM_NPU_ENV (NAME=VALUE words for the VM runtime, such
#   as POLYTIME_NPU_WAIT=1, which holds each offloaded call until the NPU deployment serves).

if [ -x "$HERE/wasm-direct-npu" ]; then
    NPU_WASM_DIRECT="${NPU_WASM_DIRECT:-$HERE/wasm-direct-npu}"
    NPU_FXB_CACHE="$HERE/fxb-cache"
else
    NPU_WASM_DIRECT="${NPU_WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-npu}"
    NPU_FXB_CACHE=/mnt/build/polydoom/fxb-cache
fi
NPU_VM_ROOT="${POLYDOOM_NPU_VM_ROOT:-/mnt/build/polydoom/vm}"
# polylogy: the class source and the polylogy/control work beside play.sh.
NPU_CLAIM="$HERE/polytime-npu-claim"
NPU_CONTROL="$HERE/polylogy_control.poly"
NPU_FRAME_BYTES=65032

# The NPU node carries a PCI function of the RNGD class's vendor.
npu_node() {
    local vendor
    vendor="$(printf '0x%04x' "$("$NPU_CLAIM" --class 2>/dev/null | jq -r '.vendor // 0')")"
    [ "$vendor" != 0x0000 ] && grep -qx "$vendor" /sys/bus/pci/devices/*/vendor 2>/dev/null
}

npu_runtime_present() {
    [ -x "$NPU_WASM_DIRECT" ] || {
        echo "play.sh --npu $NPU: runtime $NPU_WASM_DIRECT is absent (workstation: polydoom.sh npu-build; node: polydoom.sh npu-stage)" >&2
        exit 1
    }
}

# --- emulate -------------------------------------------------------------------------------------------

# play.sh continues with the npu runtime and execs it in its own run directory.
npu_emulate() {
    npu_runtime_present
    WASM_DIRECT=$NPU_WASM_DIRECT
    export POLYTIME_NPU=emulate POLYTIME_EMITTER=llvm
    export POLYTIME_LLVM_AOT_CACHE="${POLYTIME_LLVM_AOT_CACHE:-$AOT_CACHE}"
    export POLYTIME_FXB_CACHE="${POLYTIME_FXB_CACHE:-$NPU_FXB_CACHE}"
    mkdir -p "$POLYTIME_FXB_CACHE"
}

# --- device --------------------------------------------------------------------------------------------

# u32 little-endian end word of a frame file.
npu_end_word() {
    od -An -tu4 -j "$NPU_FRAME_BYTES" -N4 "$1" 2>/dev/null | tr -d ' \n'
}

# PIDs that hold a flock on file $1, from /proc/locks (read-only); status 0 when a flock exists.
npu_flock_pids() {
    local file=$1 dev ino key
    [ -e "$file" ] || return 1
    dev="$(stat -c %d "$file")"
    ino="$(stat -c %i "$file")"
    key="$(printf '%02x:%02x:%s' $((dev >> 8 & 0xfff)) $(((dev & 0xff) | (dev >> 12 & 0xfff00))) "$ino")"
    awk -v key="$key" '$2 == "FLOCK" && $6 == key { found = 1; printf " %s", $5 } END { exit !found }' /proc/locks
}

# Card state through a read-only polylogy survey of the RNGD class (`polytime-npu-claim --class`): prints
# "free BDF" for the first card a lease takes, else one "held BDF WHY" line per card; status 0 when a card is
# free. A card is free when it is unbound, on vfio-pci with a closed group, or served idle by its module.
npu_card_locks() {
    local answer
    answer="$("$NPU_CLAIM" --class | jq -c '{op: "survey", class: .}' |
        sudo -n "$NPU_WASM_DIRECT" run --edma-kind blocking --namespace polylogy --name control "$NPU_CONTROL" |
        cat)" || true
    jq -r 'if (.ok | type) != "array" then "held - polylogy: \(.error.message // "an empty answer")"
        elif any(.ok[]; .standing.state != "held") then
            (.ok | map(select(.standing.state != "held"))[0] | "free \(.function.address)")
        else .ok[] | "held \(.function.address) \(.standing.by)" end' <<<"$answer" 2>/dev/null ||
        echo "held - polylogy answers: ${answer:-nothing}"
    jq -e '.ok | type == "array" and any(.[]; .standing.state != "held")' <<<"$answer" >/dev/null 2>&1
}

# The VM's runtime lines about the NPU offload, live on this terminal while serve runs.
npu_follow_log() {
    local log=$1 pid=$2
    (
        tail -n +1 -F --pid="$pid" "$log" 2>/dev/null |
            grep -a --line-buffered -i -E 'npu|offload|Polytime linear|polydoom: (tic limit|quit|iwad)' | sed -u 's/^/==> /'
    ) &
    NPU_BANNER_PID=$!
}

npu_stop_helpers() {
    [ -n "${NPU_BANNER_PID:-}" ] || return 0
    kill "$NPU_BANNER_PID" 2>/dev/null || true
    wait "$NPU_BANNER_PID" 2>/dev/null || true
    NPU_BANNER_PID=
}

# One TERM to serve (through sudo, which relays it); serve then stops the VM and restores the card with
# every further signal ignored, so later stop paths only wait.
npu_serve_term() {
    [ -n "${NPU_SERVE_PID:-}" ] && [ -z "${NPU_SERVE_TERM:-}" ] || return 0
    NPU_SERVE_TERM=1
    sudo -n kill -TERM "$NPU_SERVE_PID" 2>/dev/null || true
}

# Cleanup runs to its end with the signals ignored (a closed ssh channel raises PIPE on each echo).
npu_device_stop() {
    local status=$?
    trap '' INT TERM HUP PIPE
    trap - EXIT
    if [ -n "${NPU_SERVE_PID:-}" ] && kill -0 "$NPU_SERVE_PID" 2>/dev/null; then
        npu_serve_term
        echo "play.sh: stopping serve (VM off, card restored)" 2>/dev/null
        wait "$NPU_SERVE_PID" 2>/dev/null || true
    fi
    npu_stop_helpers
    exit "$status"
}

npu_device() {
    local script=$HERE/npu-vm.sh work=$NPU_VM_ROOT/work
    local run=$NPU_VM_ROOT/work/trace/run log=$NPU_VM_ROOT/work/trace/wasm-direct.log runtime module
    if ! npu_node; then
        echo "play.sh --npu device: the RNGD card runs on the NPU node (ssh -Y -C furiosa-npu-sandbox /mnt/build/polydoom/play.sh --npu device); this host carries zero RNGD cards, --npu emulate runs here" >&2
        exit 1
    fi
    [ -x "$script" ] || { echo "play.sh --npu device: $script is absent (polydoom.sh npu-stage on the workstation)" >&2; exit 1; }
    npu_runtime_present
    runtime="$(realpath "$NPU_WASM_DIRECT")"
    module="$(dirname "$runtime")/furiosa_rngd.ko"
    [ -r "$module" ] || { echo "play.sh --npu device: the own module $module beside the runtime is absent (polydoom.sh npu-stage)" >&2; exit 1; }
    [ -x "$NPU_CLAIM" ] && [ -r "$NPU_CONTROL" ] || { echo "play.sh --npu device: $NPU_CLAIM or $NPU_CONTROL is absent (polydoom.sh npu-stage)" >&2; exit 1; }

    local locks line serving
    if serving="$(npu_flock_pids "$work/serve.lock")"; then
        echo "play.sh --npu device: another serve runs from $work (pid$serving, $(cat "$work/serving" 2>/dev/null || echo preparing)), the VM stays off" >&2
        echo "  play on the emulated PE meanwhile: play.sh --npu emulate ..." >&2
        exit 1
    fi
    if ! locks="$(npu_card_locks)"; then
        echo "play.sh --npu device: polylogy reads every RNGD card held, the VM stays off:" >&2
        while read -r line; do
            [ -n "$line" ] || continue
            set -- $line
            printf '  card %s  %s\n' "$2" "${*:3}" >&2
        done <<<"$locks"
        echo "  play on the emulated PE meanwhile: play.sh --npu emulate ..." >&2
        exit 1
    fi
    if ! sudo -n true 2>/dev/null; then
        echo "play.sh --npu device: serve runs as root through sudo -n; this account needs a NOPASSWD sudo rule" >&2
        exit 1
    fi

    local root watch serve_log args
    root="${POLYDOOM_PLAY_TMP:-/tmp}/polydoom-play-$(id -un)"
    mkdir -p "$root"
    find "$root" -mindepth 1 -maxdepth 1 -type d -mtime +1 -exec rm -rf {} + 2>/dev/null || true
    root="$(mktemp -d "$root/npu.XXXXXX")"
    watch=$root/watch
    serve_log=$root/serve.log
    args="$(echo "${WARP[*]} ${SKILL[*]} ${EXTRA[*]}" | tr -s ' ' | sed 's/^ //; s/ $//')"
    mkdir -p "$watch" "$SAVES"
    echo "-polydoom-watch $run $X11_ARGS -polydoom-scale $SCALE -polydoom-fps $FPS ${FLAGS[*]}" | tr -s ' ' >"$watch/polydoom.args"

    cat <<EOT
polydoom on $(hostname) --npu device: DOOM on a real RNGD card inside a one-card VFIO VM, window on DISPLAY $DISPLAY
  free card   ${locks#free } (serve leases free cards through polylogy)
  serve       sudo -n $script serve  (log $serve_log)
  game        POLYTIME_NPU=device POLYTIME_EMITTER=llvm $runtime run --namespace polydoom --name play $(realpath "$POLY")
  iwad        $IWAD
  args        -iwad $(basename "$IWAD") $args -polydoom-files
  saves       $SAVES (copied into RUN/.savegame, copied back after the run)
  run dir     $run (trace share of the VM, guest output in $log)
  window      $WASM_DIRECT run --namespace polydoom --name play $POLY  [$(cat "$watch/polydoom.args")]
  keys as in CPU play (arrows, Ctrl fire, Space use, Esc menu, F10 then Y quits); the window closes when the game ends
EOT

    local mark=$root/started
    touch "$mark"
    # serve follows this play.sh (POLYDOOM_NPU_OWNER_PID) and stops the VM once it is gone.
    npu_traps_device
    sudo -n env POLYDOOM_NPU_RUNTIME="$runtime" POLYDOOM_NPU_POLY="$(realpath "$POLY")" POLYDOOM_NPU_IWAD="$IWAD" \
        POLYDOOM_NPU_ARGS="$args" POLYDOOM_NPU_SAVES="$SAVES" POLYDOOM_NPU_VM_ROOT="$NPU_VM_ROOT" \
        POLYDOOM_NPU_RUN_SECONDS="${POLYDOOM_NPU_RUN_SECONDS:-3600}" POLYDOOM_NPU_OWNER_PID="$$" \
        POLYDOOM_NPU_ENV="${POLYDOOM_NPU_ENV:-}" \
        "$script" serve >"$serve_log" 2>&1 </dev/null &
    NPU_SERVE_PID=$!
    NPU_SERVE_TERM=

    echo "waiting for serve (initramfs, card, VM boot) ..."
    local i serve_rc=0
    for ((i = 0; i < 600; i++)); do
        [ -e "$work/serving" ] && [ "$work/serving" -nt "$mark" ] && break
        if ! kill -0 "$NPU_SERVE_PID" 2>/dev/null; then
            wait "$NPU_SERVE_PID" || serve_rc=$?
            NPU_SERVE_PID=
            echo "play.sh --npu device: serve ended with rc=$serve_rc before the run started:" >&2
            tail -n 8 "$serve_log" | sed 's/^/  /' >&2
            [ "$serve_rc" != 0 ] || serve_rc=1
            exit "$serve_rc"
        fi
        sleep 1
    done
    echo "serving $(cat "$work/serving" 2>/dev/null)"
    npu_follow_log "$log" "$NPU_SERVE_PID"

    local watch_rc=0 end
    (cd "$watch" && exec "$WASM_DIRECT" run --namespace polydoom --name play "$POLY") || watch_rc=$?
    end="$(npu_end_word "$run/frame")"
    if [ -z "$end" ] || [ "$end" = 0 ]; then
        npu_serve_term
        echo "play.sh: the window closed (wasm-direct rc=$watch_rc), serve stops the VM and restores the card"
    fi
    wait "$NPU_SERVE_PID" || serve_rc=$?
    NPU_SERVE_PID=
    npu_stop_helpers
    find "$run/.savegame" -maxdepth 1 -name 'doomsav*.dsg' -exec cp {} "$SAVES/" \; 2>/dev/null || true
    grep -a -e '^POLYDOOM_NPU_' -e 'HOST_DRIVER_RESTORE' -e 'HOST_VFIO_GROUP_BUSY' "$serve_log" | sed 's/^/  /' || true
    grep -a '^polydoom:' "$log" 2>/dev/null | tail -n 3 | sed 's/^/  /' || true
    [ "$watch_rc" = 0 ] || exit "$watch_rc"
    [ -n "$end" ] && [ "$end" != 0 ] && exit "$serve_rc"
    exit 0
}

npu_traps_device() {
    trap npu_device_stop EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 141' PIPE
    trap 'exit 143' TERM
}

case "$NPU" in
emulate) npu_emulate ;;
device) npu_device ;;
*) echo "play.sh: --npu takes emulate or device" >&2; exit 2 ;;
esac
