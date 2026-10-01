# polydoom play --npu emulate|device: sourced by play.sh after its option parsing, IWAD lookup and DISPLAY check.
#
# The PE runner polydoom-rngd runs DOOM from the same polydoom_guest.poly on an RNGD PE and publishes
# RUN/frame; the X11 window in the foreground is `wasm-direct run` of the guest's watch mode
# (-polydoom-watch RUN), which draws RUN/frame and appends the window's keys and mouse to RUN/input.
#
#   --npu emulate   polydoom-rngd --backend emulate (Unicorn PE emulator running the AArch64 images of
#                   the .poly) on this host, paced to 35 Hz, about 3 frames/s
#   --npu device    NPU node: sudo -n run-polydoom-rngd-vm.sh serve (one free card, VFIO VM, polydoom-rngd
#                   --backend device, POLYDOOM_RNGD_TICS=0) with the watch window on the VM's trace run dir
#
# Matching artifacts: the runner, the .poly it compiles and its program cache come from one place.
#   NPU node      $POLYDOOM_RNGD_ROOT/stage (polydoom-rngd, polydoom_guest.poly, program/, WADs), staged by
#                 `polydoom.sh rngd-stage`
#   workstation   /mnt/build/polydoom/target/release/polydoom-rngd, the play-build .poly
#                 (/mnt/build/polydoom/target-play/...), /mnt/build/polydoom/rngd-cache
# The program cache key is the .poly path, size and mtime plus the runner binary's size and mtime; a new key
# compiles once (about 100-135 s).
# The runner ends the watch through the RUN/frame end word (bytes 65032..65036, guest/src/protocol.rs);
# this script writes 0x200 | exit code there when the runner exits with the word still at 0.
# Knobs: POLYDOOM_RNGD_ROOT [/mnt/build/polydoom-rngd-vm], RNGD, RNGD_POLY, RNGD_CACHE,
#   POLYDOOM_NPU_RUNNER_EXTRA (extra polydoom-rngd options), POLYDOOM_RNGD_RUN_SECONDS [3600] (device VM cap).

NPU_ROOT="${POLYDOOM_RNGD_ROOT:-/mnt/build/polydoom-rngd-vm}"
NPU_STAGE="$NPU_ROOT/stage"
NPU_FRAME_BYTES=65032
NPU_FILE_BYTES=65036

# The NPU node carries Furiosa RNGD cards (PCI vendor 0x1ed2).
npu_node() {
    grep -qx 0x1ed2 /sys/bus/pci/devices/*/vendor 2>/dev/null
}

if npu_node && [ -x "$NPU_STAGE/polydoom-rngd" ]; then
    RNGD="${RNGD:-$NPU_STAGE/polydoom-rngd}"
    RNGD_POLY="${RNGD_POLY:-$NPU_STAGE/polydoom_guest.poly}"
    RNGD_CACHE="${RNGD_CACHE:-$NPU_STAGE/program}"
else
    RNGD="${RNGD:-/mnt/build/polydoom/target/release/polydoom-rngd}"
    RNGD_POLY="${RNGD_POLY:-/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly}"
    RNGD_CACHE="${RNGD_CACHE:-/mnt/build/polydoom/rngd-cache/$(basename "$RNGD_POLY" .poly).frame}"
fi

# u32 little-endian end word of a frame file.
npu_end_word() {
    od -An -tu4 -j "$NPU_FRAME_BYTES" -N4 "$1" 2>/dev/null | tr -d ' \n'
}

# Writes the end word 0x200 | code when the runner left it at 0.
npu_mark_end() {
    local frame=$1 code=$2 word
    [ -w "$frame" ] || return 0
    word="$(npu_end_word "$frame")"
    [ -n "$word" ] && [ "$word" != 0 ] && return 0
    word=$((0x200 | (code & 0xff)))
    printf "$(printf '\\%03o\\%03o\\000\\000' $((word & 255)) $((word >> 8 & 255)))" |
        dd of="$frame" bs=1 seek="$NPU_FRAME_BYTES" conv=notrunc status=none 2>/dev/null || true
}

# The program cache answers the runner's key for the runner's .poly and the runner binary ($1, default $RNGD).
npu_program_state() {
    local text=$RNGD_CACHE/program.txt runner=${1:-$RNGD}
    if [ -r "$text" ] &&
        grep -qx "source=$(realpath "$RNGD_POLY")" "$text" &&
        grep -qx "source_bytes=$(stat -c %s "$RNGD_POLY")" "$text" &&
        grep -qx "source_mtime_ns=$(stat -c %.9Y "$RNGD_POLY" | tr -d .)" "$text" &&
        grep -qx "compiler_bytes=$(stat -c %s "$runner")" "$text" &&
        grep -qx "compiler_mtime_ns=$(stat -c %.9Y "$runner" | tr -d .)" "$text"; then
        echo "cached"
    else
        echo "compiles on start (about 100-135 s)"
    fi
}

# Frame time line from a runner log: mean backend_ms over the steps after the first, boot time.
npu_frame_line() {
    awk -v label="$2" '
        function ms(   i, v) { for (i = 1; i <= NF; i++) if ($i ~ /^backend_ms=/) { v = $i; sub("backend_ms=", "", v); return v + 0 } return 0 }
        /^rngd boot / { boot = ms() }
        /^rngd step / { n++; if (n > 1) { sum += ms(); m++ } }
        END {
            if (m > 0) printf "%s: PE frame time %.1f ms (%.2f frames/s) over %d frames, boot %.2f s\n", label, sum / m, 1000 * m / sum, m, boot / 1000
            else if (n > 0) printf "%s: %d frame, boot %.2f s\n", label, n, boot / 1000
        }' "$1" 2>/dev/null
}

# Background banner: waits for six runner steps (or the summary), then prints the frame time.
npu_banner_after_frames() {
    local log=$1 label=$2 pid=$3 i
    for ((i = 0; i < 1200; i++)); do
        if [ -r "$log" ]; then
            [ "$(grep -c '^rngd step ' "$log" 2>/dev/null)" -ge 6 ] && break
            grep -q '^rngd summary' "$log" 2>/dev/null && break
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.5
    done
    local line
    line="$(npu_frame_line "$log" "$label")"
    [ -n "$line" ] && printf '\n==> %s\n' "$line"
    return 0
}

# DOOM arguments for the PE run: -iwad NAME first, then the play options and the extra arguments.
npu_doom_args() {
    echo "-iwad $1 ${WARP[*]} ${SKILL[*]} ${EXTRA[*]}" | tr -s ' ' | sed 's/ $//'
}

# The run's own directory, made once the mode passed its refusal checks.
npu_make_dir() {
    local root="${POLYDOOM_PLAY_TMP:-/tmp}/polydoom-play-$(id -un)"
    mkdir -p "$root"
    find "$root" -mindepth 1 -maxdepth 1 -type d -mtime +1 -exec rm -rf {} + 2>/dev/null || true
    NPU_DIR="$(mktemp -d "$root/npu.XXXXXX")"
}

# Background loop that sends TERM to $2 once process $1 (play.sh) is gone, so the runner ends together
# with a killed play.sh.
npu_follow_owner() {
    local owner=$1 target=$2
    (
        exec </dev/null >/dev/null 2>&1
        while kill -0 "$owner" 2>/dev/null; do sleep 2; done
        kill -TERM "$target" 2>/dev/null || true
    ) &
    NPU_FOLLOW_PID=$!
}

# Signal traps of both modes: each one leaves through the EXIT trap, which stops the runner or serve.
npu_traps() {
    trap "$1" EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 141' PIPE
    trap 'exit 143' TERM
}

NPU_WATCH_ARGS="$X11_ARGS -polydoom-scale $SCALE -polydoom-fps $FPS ${FLAGS[*]}"
NPU_KEYS="  keys as in CPU play (arrows, Ctrl fire, Space use, Esc menu, F10 then Y quits); the window closes when the PE run ends"

# --- emulate -------------------------------------------------------------------------------------------

npu_emulate() {
    [ -x "$RNGD" ] || { echo "play.sh --npu emulate: runner $RNGD is absent (build: polydoom.sh rngd-emulate or rngd-stage)" >&2; exit 1; }
    [ -f "$RNGD_POLY" ] || { echo "play.sh --npu emulate: guest $RNGD_POLY is absent" >&2; exit 1; }
    npu_make_dir
    local run=$NPU_DIR/run watch=$NPU_DIR/watch log=$NPU_DIR/run/rngd.log args
    mkdir -p "$run" "$watch"
    head -c "$NPU_FILE_BYTES" /dev/zero >"$run/frame"
    head -c 516 /dev/zero >"$run/input"
    args="$(npu_doom_args "$(basename "$IWAD")")"
    echo "-polydoom-watch $run $NPU_WATCH_ARGS" | tr -s ' ' >"$watch/polydoom.args"

    cat <<EOF
polydoom on $(hostname) --npu emulate: DOOM on the emulated RNGD PE, window "polydoom (wasm-direct run)" on DISPLAY $DISPLAY
  backend  emulate (Unicorn PE emulator, AArch64 images of the .poly), paced to 35 Hz, about 3 frames/s
  runner   $RNGD
  guest    $RNGD_POLY
  program  $RNGD_CACHE ($(npu_program_state))
  iwad     $IWAD
  args     $args
  run dir  $run (frame, input, rngd.log, shots/)
  window   $WASM_DIRECT run --namespace polydoom --name play $POLY  [$(cat "$watch/polydoom.args")]
$NPU_KEYS
EOF

    # The runner lives in a subshell that marks the end word when it exits; TERM stops it.
    npu_traps npu_emulate_stop
    (
        child=
        trap '[ -z "$child" ] || kill -TERM "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true; npu_mark_end "$run/frame" 143; exit 143' TERM HUP
        # shellcheck disable=SC2086
        "$RNGD" --backend emulate --poly "$RNGD_POLY" --cache "$RNGD_CACHE" --iwad "$IWAD" --args "$args" \
            --run-dir "$run" --no-count --png "$run/shots" --png-every 0 ${POLYDOOM_NPU_RUNNER_EXTRA:-} &
        child=$!
        rc=0
        wait "$child" || rc=$?
        npu_mark_end "$run/frame" "$rc"
        exit "$rc"
    ) >"$log" 2>&1 </dev/null &
    NPU_RUNNER_PID=$!
    npu_follow_owner "$$" "$NPU_RUNNER_PID"
    npu_banner_after_frames "$log" "npu emulate" "$NPU_RUNNER_PID" &
    NPU_BANNER_PID=$!

    local watch_rc=0 runner_rc=0 end
    (cd "$watch" && exec "$WASM_DIRECT" run --namespace polydoom --name play "$POLY") || watch_rc=$?
    end="$(npu_end_word "$run/frame")"
    if [ -z "$end" ] || [ "$end" = 0 ]; then
        echo "play.sh: the window closed (wasm-direct rc=$watch_rc), the PE runner stops"
        kill "$NPU_BANNER_PID" 2>/dev/null || true
        kill -TERM "$NPU_RUNNER_PID" 2>/dev/null || true
        wait "$NPU_RUNNER_PID" 2>/dev/null || true
        runner_rc=0
    else
        wait "$NPU_RUNNER_PID" || runner_rc=$?
        printf 'play.sh: the PE run ended (end word 0x%x, polydoom-rngd rc=%s, wasm-direct rc=%s)\n' "$end" "$runner_rc" "$watch_rc"
    fi
    NPU_RUNNER_PID=
    wait "$NPU_BANNER_PID" 2>/dev/null || true
    NPU_BANNER_PID=
    grep -a '^rngd summary' "$log" | sed 's/^/  /' || true
    npu_frame_line "$log" "npu emulate" | sed 's/^/  /' || true
    [ "$runner_rc" = 0 ] || tail -n 5 "$log" | sed 's/^/  runner: /'
    [ "$watch_rc" = 0 ] || exit "$watch_rc"
    exit "$runner_rc"
}

# Cleanup runs to its end with the signals ignored (a closed ssh channel raises PIPE on each echo).
npu_emulate_stop() {
    local status=$?
    trap '' INT TERM HUP PIPE
    trap - EXIT
    if [ -n "${NPU_RUNNER_PID:-}" ] && kill -0 "$NPU_RUNNER_PID" 2>/dev/null; then
        kill -TERM "$NPU_RUNNER_PID" 2>/dev/null || true
        wait "$NPU_RUNNER_PID" 2>/dev/null || true
    fi
    npu_stop_helpers
    exit "$status"
}

npu_stop_helpers() {
    local pid
    for pid in "${NPU_BANNER_PID:-}" "${NPU_FOLLOW_PID:-}"; do
        [ -n "$pid" ] || continue
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    NPU_BANNER_PID=
    NPU_FOLLOW_PID=
}

# --- device --------------------------------------------------------------------------------------------

# PIDs that hold a flock on file $1, from /proc/locks (read-only); status 0 when a flock exists.
npu_flock_pids() {
    local file=$1 dev ino key
    [ -e "$file" ] || return 1
    dev="$(stat -c %d "$file")"
    ino="$(stat -c %i "$file")"
    key="$(printf '%02x:%02x:%s' $((dev >> 8 & 0xfff)) $(((dev & 0xff) | (dev >> 12 & 0xfff00))) "$ino")"
    awk -v key="$key" '$2 == "FLOCK" && $6 == key { found = 1; printf " %s", $5 } END { exit !found }' /proc/locks
}

# Card state, read-only, with the criteria serve's select_card uses: prints "free BUS" for the first card
# serve can take, else one "held BUS WHY PID..." line per card. A card is held when it sits on a driver
# other than furiosa_rngd (a VM holds it through vfio-pci), carries a driver_override, has its
# /dev/vfio/<group> present, or when its lock /run/lock/polytime-rngd-BUS-vm.lock carries a flock.
# The PIDs come from sudo -n fuser on the group or the lock, the qemu command lines naming the card,
# or /proc/locks.
npu_card_locks() {
    local bus card device driver override group lock why holders
    for bus in 9d 9e e3 e4; do
        card=0000:$bus:00.0
        device=/sys/bus/pci/devices/$card
        [ -d "$device" ] || continue
        driver=none
        [ -L "$device/driver" ] && driver="$(basename "$(readlink -f "$device/driver")")"
        override="$(cat "$device/driver_override" 2>/dev/null || echo '(null)')"
        group="$(basename "$(readlink -f "$device/iommu_group")")"
        lock=/run/lock/polytime-rngd-$bus-vm.lock
        why=""
        holders=""
        if [ "$driver" != furiosa_rngd ]; then why="driver=$driver"
        elif [ "$override" != '(null)' ]; then why="driver_override=$override"
        elif [ -e "/dev/vfio/$group" ]; then why="vfio-group=$group"
        elif holders="$(npu_flock_pids "$lock")"; then why="lock=$lock"
        fi
        if [ -z "$why" ]; then
            echo "free $bus"
            return 0
        fi
        if [ -e "/dev/vfio/$group" ]; then
            holders="$(sudo -n fuser "/dev/vfio/$group" 2>/dev/null | tr -s ' ' || true)"
        elif [ "${why%%=*}" = lock ]; then
            holders="$(sudo -n fuser "$lock" 2>/dev/null | tr -s ' ' || true)"
            [ -n "${holders// /}" ] || holders="$(npu_flock_pids "$lock" || true)"
        fi
        [ -n "${holders// /}" ] || holders=" $({ pgrep -f "vfio-pci,host=$card" || true; } | tr '\n' ' ')"
        echo "held $bus $why$holders"
    done
    return 1
}

npu_device() {
    local script=$NPU_ROOT/run-polydoom-rngd-vm.sh work=$NPU_ROOT/work trace=$NPU_ROOT/work/trace
    local run=$NPU_ROOT/work/trace/run
    if ! npu_node; then
        echo "play.sh --npu device: the real RNGD PE runs on the NPU node (ssh -Y -C furiosa-npu-sandbox /mnt/build/polydoom/play.sh --npu device); this host carries no RNGD card, --npu emulate runs here" >&2
        exit 1
    fi
    [ -x "$script" ] || { echo "play.sh --npu device: $script is absent (polydoom.sh rngd-stage on the workstation)" >&2; exit 1; }

    local locks line bus why pid serving
    if serving="$(npu_flock_pids "$work/serve.lock")"; then
        echo "play.sh --npu device: another serve runs from $work (pid$serving, $(cat "$work/serving" 2>/dev/null || echo preparing)), the VM stays off" >&2
        echo "  play on the emulated PE meanwhile: play.sh --npu emulate ..." >&2
        exit 1
    fi
    if ! locks="$(npu_card_locks)"; then
        echo "play.sh --npu device: every RNGD card is held (vfio-pci binding, driver_override, open /dev/vfio group or card lock), the VM stays off:" >&2
        while read -r line; do
            [ -n "$line" ] || continue
            set -- $line
            bus=$2
            why=$3
            shift 3
            printf '  card %s  %s' "$bus" "$why" >&2
            if [ $# = 0 ]; then printf ' (bound for another VM, its group idle right now)' >&2; else printf ', held by' >&2; fi
            for pid in "$@"; do
                printf '\n    pid %s %s' "$pid" "$(ps -o user=,etime=,args= -p "$pid" 2>/dev/null | tr -s ' ' | cut -c1-160 || echo exited)" >&2
            done
            printf '\n' >&2
        done <<<"$locks"
        echo "  play on the emulated PE meanwhile: play.sh --npu emulate ..." >&2
        exit 1
    fi
    if ! sudo -n true 2>/dev/null; then
        echo "play.sh --npu device: serve runs as root through sudo -n; this account needs a NOPASSWD sudo rule" >&2
        exit 1
    fi

    # The VM mounts the stage alone, so the IWAD comes from the stage.
    local name wad args
    name="$(basename "$IWAD")"
    if [ -f "$NPU_STAGE/$name" ]; then wad="$NPU_STAGE/$name"
    elif [ "$name" = doom1.wad ] && [ -f "$NPU_STAGE/doom.wad" ]; then wad="$NPU_STAGE/doom.wad"
    else
        echo "play.sh --npu device: the VM reads WADs from $NPU_STAGE; $name sits outside it" >&2
        exit 1
    fi
    npu_make_dir
    local watch=$NPU_DIR/watch serve_log=$NPU_DIR/serve.log
    args="$(npu_doom_args "$(basename "$wad")")"
    mkdir -p "$watch"
    echo "-polydoom-watch $run $NPU_WATCH_ARGS" | tr -s ' ' >"$watch/polydoom.args"

    cat <<EOT
polydoom on $(hostname) --npu device: DOOM on a real RNGD PE inside a one-card VFIO VM, window on DISPLAY $DISPLAY
  free card   ${locks#free } (serve takes its lock)
  serve       sudo -n $script serve  (POLYDOOM_RNGD_TICS=0, log $serve_log)
  runner      $NPU_STAGE/polydoom-rngd --backend device, program $NPU_STAGE/program ($(RNGD_POLY=$NPU_STAGE/polydoom_guest.poly RNGD_CACHE=$NPU_STAGE/program npu_program_state "$NPU_STAGE/polydoom-rngd"))
  iwad        $wad
  args        $args
  run dir     $run (trace dir of the VM)
  window      $WASM_DIRECT run --namespace polydoom --name play $POLY  [$(cat "$watch/polydoom.args")]
$NPU_KEYS
EOT

    local mark=$NPU_DIR/started
    touch "$mark"
    # serve follows this play.sh (POLYDOOM_RNGD_OWNER_PID) and stops the VM once it is gone.
    npu_traps npu_device_stop
    sudo -n env POLYDOOM_RNGD_TICS=0 POLYDOOM_RNGD_ARGS="$args" POLYDOOM_RNGD_WAD="$wad" \
        POLYDOOM_RNGD_RUN_SECONDS="${POLYDOOM_RNGD_RUN_SECONDS:-3600}" POLYDOOM_RNGD_ROOT="$NPU_ROOT" \
        POLYDOOM_RNGD_OWNER_PID="$$" \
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
    npu_banner_after_frames "$trace/polydoom-rngd.log" "npu device" "$NPU_SERVE_PID" &
    NPU_BANNER_PID=$!

    local watch_rc=0 end
    (cd "$watch" && exec "$WASM_DIRECT" run --namespace polydoom --name play "$POLY") || watch_rc=$?
    end="$(npu_end_word "$run/frame")"
    if [ -z "$end" ] || [ "$end" = 0 ]; then
        npu_serve_term
        echo "play.sh: the window closed (wasm-direct rc=$watch_rc), serve stops the VM and restores the card"
    fi
    wait "$NPU_SERVE_PID" || serve_rc=$?
    NPU_SERVE_PID=
    npu_mark_end "$run/frame" "$serve_rc"
    grep -a -e '^POLYDOOM_RNGD_EXIT' -e 'HOST_DRIVER_RESTORE' -e 'HOST_VFIO_GROUP_BUSY' -e '^POLYDOOM_RNGD_SERVED' "$serve_log" | sed 's/^/  /' || true
    grep -a '^rngd summary' "$trace/polydoom-rngd.log" 2>/dev/null | sed 's/^/  /' || true
    npu_frame_line "$trace/polydoom-rngd.log" "npu device" | sed 's/^/  /' || true
    [ "$watch_rc" = 0 ] || exit "$watch_rc"
    [ -n "$end" ] && [ "$end" != 0 ] && exit "$serve_rc"
    exit 0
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

case "$NPU" in
emulate) npu_emulate ;;
device) npu_device ;;
*) echo "play.sh: --npu takes emulate or device" >&2; exit 2 ;;
esac
