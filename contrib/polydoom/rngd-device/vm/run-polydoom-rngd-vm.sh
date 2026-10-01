#!/usr/bin/env bash
set -Eeuo pipefail

# DOOM on a real Furiosa RNGD PE: one exclusive polydoom-rngd run inside a
# single-card VFIO/KVM Linux guest, frames live on the player's PC over ssh -Y.
# Modeled on hack/polytime/furiosa-npu/run-gptoss-aot-own-4card-vm.sh and
# run-marker-direct-vm.sh.
#
#   stage    (workstation) copy polydoom-rngd, the .poly, its compiled program,
#            WADs, firmware, the own module, viewer, runtime and this script to
#            the node stage; the VM kernel and 9p modules come from a node stage
#   prepare  (node, root) build the guest initramfs
#   serve    (node, root) take one free card through vfio-pci, run
#            polydoom-rngd --backend device in the VM, restore furiosa_rngd,
#            PNGs of the last frame after the VM exits
#   watch    (node, ssh -Y) the guest's own X11 client (wasm-direct run with
#            -polydoom-watch) shows the NPU frames from the trace share and
#            sends keys and mouse back into the run's input ring; the staged
#            runtime ($stage/wasm-direct, a link to the file `stage` copied)
#            runs the staged .poly, so the runner and the window run one guest
#   snap     (node) PNG of the current trace frame
#
# The VM mounts the node stage read-only at its node path and the trace
# directory read-write at /trace. The runner command line inside the VM:
#   polydoom-rngd --backend device --poly $stage/polydoom_guest.poly --program $stage/program
#     --iwad $stage/doom.wad --args '-warp 1 1' --tics 350 --run-dir /trace/run
# The program cache key (path, size, mtime of the .poly; size, mtime of
# polydoom-rngd) matches on the node because the stage keeps the same path and
# whole-second mtimes on every host.

remote=${POLYDOOM_RNGD_REMOTE:-furiosa-npu-sandbox}
node_root=${POLYDOOM_RNGD_ROOT:-/mnt/build/polydoom-rngd-vm}
stage=$node_root/stage
work=$node_root/work
trace=$work/trace
run_dir=$trace/run

# Workstation inputs for `stage`.
local_rngd=${POLYDOOM_RNGD_LOCAL_BINARY:-/mnt/build/polydoom/target/release/polydoom-rngd}
local_poly=${POLY:-/mnt/build/polydoom/target-play/polyasm32-unknown-unknown/release/polydoom_guest.poly}
local_viewer=${POLYDOOM_VIEWER:-/mnt/build/polydoom/target/release/polydoom-viewer}
local_wasm_direct=${WASM_DIRECT:-/mnt/build/polydoom/bin/wasm-direct-production}
local_wad_dir=${POLYDOOM_WAD_DIR:-/mnt/build/polydoom/wad}
local_firmware=${RNGD_FIRMWARE_DIR:-/mnt/build/polytime-npu-work/marker-direct-stage}
local_module=${RNGD_MODULE:-/mnt/build/polytime-goal2-gpt/own-r13-module-7.0.0-30/furiosa_rngd.ko}
kernel_stage=${RNGD_KERNEL_STAGE:-/mnt/build/custom-gpt-oss-vm}

# Node stage contents.
binary=$stage/polydoom-rngd
poly=$stage/polydoom_guest.poly
program=$stage/program
module=$stage/furiosa_rngd.ko
module_source=$stage/modules
wad=${POLYDOOM_RNGD_WAD:-$stage/doom.wad}
bootloader=$stage/bootloader.signed
firmware=$stage/firmware.bin
viewer=$stage/polydoom-viewer
# `stage` copies $WASM_DIRECT under its own name and links wasm-direct to it.
wasm_direct=$stage/wasm-direct

kernel_release=${POLYDOOM_RNGD_KERNEL_RELEASE:-7.0.0-30-generic}
kernel=${POLYDOOM_RNGD_KERNEL:-$stage/vmlinuz-$kernel_release}
initramfs=$work/initramfs.cpio.gz

chip=${POLYDOOM_RNGD_CHIP:-0}
pe_mask=${POLYDOOM_RNGD_PE_MASK:-1}
timeout_ms=${POLYDOOM_RNGD_TIMEOUT_MS:-60000}
tics=${POLYDOOM_RNGD_TICS:-350}
doom_args=${POLYDOOM_RNGD_ARGS:--warp 1 1}
memory=${POLYDOOM_RNGD_MEMORY:-cached}
png_every=${POLYDOOM_RNGD_PNG_EVERY:-70}
extra=${POLYDOOM_RNGD_EXTRA:-}
guest_mem=${POLYDOOM_RNGD_GUEST_MEM:-2G}
run_seconds=${POLYDOOM_RNGD_RUN_SECONDS:-900}
# serve keeps this much MemAvailable free beside the VM (the node also runs
# another session's large VM), in MiB.
mem_margin_mib=${POLYDOOM_RNGD_MEM_MARGIN_MIB:-2048}
# play.sh passes its PID: serve stops the VM and restores the card once that
# process is gone.
owner_pid=${POLYDOOM_RNGD_OWNER_PID:-}

cards=(0000:9d:00.0 0000:9e:00.0 0000:e3:00.0 0000:e4:00.0)
host_driver=/sys/bus/pci/drivers/furiosa_rngd
vfio_driver=/sys/bus/pci/drivers/vfio-pci

# --- stage: place the run's inputs on the node (scp, no VM) -----------------

stage_remote() {
  local mirror=$stage file
  for file in "$local_rngd" "$local_poly" "$local_viewer" "$local_wasm_direct" "$local_wad_dir/doom1.wad"; do
    [ -r "$file" ] || { printf 'stage input %s is absent\n' "$file" >&2; exit 1; }
  done
  # The workstation mirror keeps the node path, so the program cache key
  # (canonical .poly path, size, mtime) is the key the VM computes.
  local runtime_name
  runtime_name=$(basename "$local_wasm_direct")
  mkdir -p "$mirror"
  cp "$local_rngd" "$mirror/polydoom-rngd"
  touch -d "@$(stat -c %Y "$local_rngd")" "$mirror/polydoom-rngd"
  cp "$local_poly" "$mirror/polydoom_guest.poly"
  touch -d "@$(stat -c %Y "$local_poly")" "$mirror/polydoom_guest.poly"
  "$mirror/polydoom-rngd" --poly "$mirror/polydoom_guest.poly" --cache "$mirror/program" --compile-only
  ssh -o BatchMode=yes "$remote" "mkdir -p '$stage/program' '$stage/modules' '$trace'"
  scp -q -p "$mirror/polydoom-rngd" "$mirror/polydoom_guest.poly" "$local_viewer" "$local_wasm_direct" "$remote:$stage/"
  scp -q -p "$mirror/program/"* "$remote:$stage/program/"
  scp -q -p "$local_wad_dir/doom1.wad" "$remote:$stage/doom.wad"
  for file in freedoom-0.13.0/freedoom1.wad freedoom-0.13.0/freedoom2.wad; do
    if [ -r "$local_wad_dir/$file" ]; then scp -q -p "$local_wad_dir/$file" "$remote:$stage/"; fi
  done
  # The firmware pair and the own module go up when the workstation holds
  # them; otherwise the node stage keeps the copies an earlier stage placed.
  if [ -r "$local_firmware/furiosa-opt-bootloader.signed" ] && [ -r "$local_firmware/furiosa-opt-firmware.bin" ]; then
    scp -q -p "$local_firmware/furiosa-opt-bootloader.signed" "$remote:$stage/bootloader.signed"
    scp -q -p "$local_firmware/furiosa-opt-firmware.bin" "$remote:$stage/firmware.bin"
  fi
  if [ -r "$local_module" ]; then scp -q -p "$local_module" "$remote:$stage/furiosa_rngd.ko"; fi
  scp -q -p "$0" "$remote:$node_root/run-polydoom-rngd-vm.sh"
  ssh -o BatchMode=yes "$remote" "set -e
    for name in bootloader.signed firmware.bin furiosa_rngd.ko; do
      [ -r '$stage/'\$name ] || { echo \"stage $stage/\$name is absent: set RNGD_FIRMWARE_DIR / RNGD_MODULE on the workstation\" >&2; exit 1; }
    done
    [ -r '$stage/vmlinuz-$kernel_release' ] || cp '$kernel_stage/vmlinuz-$kernel_release' '$stage/'
    for name in netfs 9pnet 9pnet_virtio 9p; do
      [ -r '$stage/modules/'\$name.ko ] || cp '$kernel_stage/stage/modules/'\$name.ko '$stage/modules/'
    done
    chmod 755 '$node_root/run-polydoom-rngd-vm.sh' '$stage/polydoom-rngd' '$stage/polydoom-viewer' '$stage/$runtime_name'
    ln -sfn '$runtime_name' '$stage/wasm-direct'
    ls -la '$stage' '$stage/program' '$stage/modules'"
  printf 'POLYDOOM_RNGD_STAGED remote=%s stage=%s\n' "$remote" "$stage"
  printf 'serve: ssh %s sudo %s/run-polydoom-rngd-vm.sh serve\n' "$remote" "$node_root"
  printf 'watch: ssh -Y -C %s %s/run-polydoom-rngd-vm.sh watch\n' "$remote" "$node_root"
}

# --- prepare: build the guest initramfs -------------------------------------

copy_dynamic_libraries() {
  local target=$1 root=$2 path
  while read -r path; do
    [ -r "$path" ] || continue
    cp -L --parents "$path" "$root"
  done < <(ldd "$target" 2>/dev/null | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | sort -u)
}

# The staged program answers the runner's cache key for the staged .poly and
# the staged polydoom-rngd (whole-second mtimes on the stage).
program_matches() {
  local text=$program/program.txt
  [ -r "$text" ] &&
    grep -qx "source=$poly" "$text" &&
    grep -qx "source_bytes=$(stat -c %s "$poly")" "$text" &&
    grep -qx "source_mtime_ns=$(stat -c %Y "$poly")000000000" "$text" &&
    grep -qx "compiler_bytes=$(stat -c %s "$binary")" "$text" &&
    grep -qx "compiler_mtime_ns=$(stat -c %Y "$binary")000000000" "$text"
}

prepare() {
  [ "$(id -u)" = 0 ]
  local file
  for file in "$binary" "$poly" "$program/program.txt" "$wad" "$bootloader" "$firmware" "$module" "$kernel"; do
    [ -r "$file" ] || { printf 'stage file %s is absent\n' "$file" >&2; exit 1; }
  done
  [[ $(modinfo -F vermagic "$module") == "$kernel_release "* ]]

  # The stage is read-only inside the VM, so the runner takes the stored
  # program as it stands (--program); the key lines name what it came from.
  local source_args="--poly $poly --program $program"
  program_matches ||
    printf 'program key differs from %s and %s: the VM runs the stored program as it stands\n' "$poly" "$binary" >&2

  local root=$work/root module_name source
  mkdir -p "$work" "$trace"
  rm -rf "$root"
  mkdir -p "$root/bin" "$root/usr/bin" "$root/modules" "$root/proc" "$root/sys" \
    "$root/dev" "$root/tmp" "$root/trace" "$root$stage"
  cp /usr/bin/busybox "$root/bin/busybox"
  for applet in sh mount insmod cat basename sleep poweroff seq tee mkdir; do
    ln -sfn busybox "$root/bin/$applet"
  done
  cp "$binary" "$root/usr/bin/polydoom-rngd"
  chmod 755 "$root/usr/bin/polydoom-rngd"
  copy_dynamic_libraries "$binary" "$root"
  cp "$module" "$root/modules/furiosa_rngd.ko"
  : >"$root/modules.list"
  for module_name in netfs 9pnet 9pnet_virtio 9p; do
    source=$module_source/$module_name.ko
    if [[ -r $source ]]; then
      cp "$source" "$root/modules/$module_name.ko"
      printf '/modules/%s.ko\n' "$module_name" >>"$root/modules.list"
    fi
  done

  cat >"$root/init" <<GUEST_INIT
#!/bin/sh
set -u
(
  set -e
  set -o pipefail
  export PATH=/bin:/usr/bin
  mount -t proc proc /proc
  mount -t sysfs sysfs /sys
  mount -t devtmpfs devtmpfs /dev
  mount -t tmpfs -o size=64M tmpfs /tmp
  while read -r module; do insmod "\$module"; done </modules.list
  mount -t 9p -o trans=virtio,version=9p2000.L,cache=none,msize=262144 trace /trace
  mount -t 9p -o trans=virtio,version=9p2000.L,cache=none,msize=262144,ro stage $stage
  insmod /modules/furiosa_rngd.ko
  for i in \$(seq 1 50); do
    [ -c /dev/rngd/npu${chip}mgmt ] && break
    sleep 1
  done
  [ -c /dev/rngd/npu${chip}mgmt ]
  echo POLYDOOM_RNGD_DRIVER_READY
  mkdir -p /trace/run /trace/shots
  /usr/bin/polydoom-rngd --backend device --memory ${memory} \\
    --devfs /dev/rngd --chip ${chip} --pe-mask ${pe_mask} \\
    --bootloader $bootloader --firmware $firmware --timeout-ms ${timeout_ms} \\
    ${source_args} \\
    --iwad $wad --args '${doom_args}' --tics ${tics} --run-dir /trace/run \\
    --png /trace/shots --png-every ${png_every} ${extra} 2>&1 | tee /trace/polydoom-rngd.log
  echo POLYDOOM_RNGD_RUN_DONE
)
status=\$?
echo "POLYDOOM_RNGD_EXIT rc=\$status"
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  printf 'POLYDOOM_RNGD_PREPARED initramfs=%s kernel=%s runner=[%s]\n' "$initramfs" "$kernel" "$source_args"
}

# --- serve: one card, one run -----------------------------------------------

card=
lock_fd=
owned=0
vm_pid=
tail_pid=
owner_watch_pid=

# Stops the VM and returns the card to furiosa_rngd. It runs to its end with
# INT, TERM, HUP and PIPE ignored, keeps set +e, and a repeated call returns
# at once, so the normal path, the EXIT trap and every signal trap call it.
# The status is 0 when the card sits on furiosa_rngd.
restore_card() {
  trap '' INT TERM HUP PIPE
  set +e
  local status=0 device group i
  if [[ -n $owner_watch_pid ]]; then
    kill "$owner_watch_pid" 2>/dev/null
    wait "$owner_watch_pid" 2>/dev/null
    owner_watch_pid=
  fi
  if [[ -n $vm_pid ]]; then
    # timeout forwards TERM to qemu and sends KILL 10 s later.
    kill -0 "$vm_pid" 2>/dev/null && kill -TERM "$vm_pid" 2>/dev/null
    wait "$vm_pid" 2>/dev/null
    vm_pid=
  fi
  if [[ -n $tail_pid ]]; then
    kill "$tail_pid" 2>/dev/null
    wait "$tail_pid" 2>/dev/null
    tail_pid=
  fi
  rm -f "$work/serving"
  if [[ $owned == 1 && -n $card ]]; then
    device=/sys/bus/pci/devices/$card
    group=$(basename "$(readlink -f "$device/iommu_group")")
    # The vfio-pci unbind waits for every holder of the group; qemu gets 5 s,
    # then KILL and 5 s more. A group still open after that stays on vfio-pci
    # for manual recovery (HOST_VFIO_GROUP_BUSY), so serve itself ends.
    for i in $(seq 1 100); do
      if [[ ! -e /dev/vfio/$group ]] || ! fuser "/dev/vfio/$group" >/dev/null 2>&1; then
        break
      fi
      ((i == 50)) && fuser -k -KILL "/dev/vfio/$group" >/dev/null 2>&1
      sleep 0.1
    done
    if [[ -e /dev/vfio/$group ]] && fuser "/dev/vfio/$group" >/dev/null 2>&1; then
      printf 'HOST_VFIO_GROUP_BUSY %s %s\n' "$card" "$group" >&2
      return 1
    fi
    if [[ $(readlink -f "$device/driver") == "$vfio_driver" ]]; then
      printf '%s' "$card" >"$vfio_driver/unbind"
    fi
    printf '\n' >"$device/driver_override"
    if [[ ! -L $device/driver ]]; then
      printf '%s' "$card" >"$host_driver/bind"
    fi
    if [[ $(readlink -f "$device/driver") == "$host_driver" && $(<"$device/driver_override") == '(null)' ]]; then
      owned=0
      printf 'HOST_DRIVER_RESTORED %s\n' "$card"
    else
      printf 'HOST_DRIVER_RESTORE_FAILED %s\n' "$card" >&2
      status=1
    fi
  fi
  return "$status"
}

# Trap handler: restore, then exit with the signal's status (or the exit's).
serve_exit() {
  local status=${1:-$?}
  trap '' INT TERM HUP PIPE
  trap - EXIT
  restore_card || status=1
  exit "$status"
}

select_card() {
  local candidate device group fd=20
  for candidate in "${cards[@]}"; do
    device=/sys/bus/pci/devices/$candidate
    [[ -d $device ]] || continue
    [[ $(<"$device/vendor") == 0x1ed2 && $(<"$device/device") == 0x0001 ]] || continue
    [[ $(readlink -f "$device/driver") == "$host_driver" ]] || continue
    [[ $(<"$device/driver_override") == '(null)' ]] || continue
    group=$(basename "$(readlink -f "$device/iommu_group")")
    [[ $(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l) == 1 ]] || continue
    if eval "exec ${fd}>/run/lock/polytime-rngd-${candidate:5:2}-vm.lock" && flock -n "$fd"; then
      card=$candidate
      lock_fd=$fd
      return 0
    fi
    eval "exec ${fd}>&-"
  done
  return 1
}

# Fresh run files the VM writes (frame with its end word) and the watcher
# writes (input), owned by the account that called sudo.
reset_run_dir() {
  rm -rf "$run_dir" "$trace/shots" "$trace"/*.png "$trace/polydoom-rngd.log"
  mkdir -p "$run_dir" "$trace/shots"
  head -c 65036 /dev/zero >"$run_dir/frame"
  head -c 516 /dev/zero >"$run_dir/input"
  chmod 755 "$trace" "$run_dir" "$trace/shots"
  chmod 666 "$run_dir/frame" "$run_dir/input"
  if [[ ${SUDO_UID:-} =~ ^[0-9]+$ && ${SUDO_GID:-} =~ ^[0-9]+$ ]]; then
    chown "$SUDO_UID:$SUDO_GID" "$run_dir/frame" "$run_dir/input"
  fi
}

snap() {
  local out=${1:-$trace/rngd-now.png}
  "$viewer" snap "$run_dir/frame" "$out"
}

# Guest memory in MiB from qemu's -m syntax (4G, 2048M, 2048).
guest_mem_mib() {
  case $guest_mem in
    *[Gg]) echo $((${guest_mem%?} * 1024)) ;;
    *[Mm]) echo "${guest_mem%?}" ;;
    *) echo "$guest_mem" ;;
  esac
}

# One serve (or prepare) per work directory: root/, the initramfs, trace/run
# and serve.log belong to the lock holder (and its qemu, which inherits fd 21).
take_serve_lock() {
  mkdir -p "$work" "$trace"
  exec 21>>"$work/serve.lock"
  if ! flock -n 21; then
    printf 'Another serve runs from %s (serving: %s); the VM stays off.\n' "$work" \
      "$(cat "$work/serving" 2>/dev/null || echo 'preparing')" >&2
    exit 1
  fi
}

serve() {
  [ "$(id -u)" = 0 ]
  take_serve_lock
  [ -r "$kernel" ]
  local need_mib avail_mib
  need_mib=$(($(guest_mem_mib) + mem_margin_mib))
  avail_mib=$(($(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) / 1024))
  if ((avail_mib < need_mib)); then
    printf 'MemAvailable %s MiB is below guest memory %s + %s MiB margin: the VM stays off.\n' \
      "$avail_mib" "$guest_mem" "$mem_margin_mib" >&2
    exit 1
  fi
  if ! select_card; then
    printf 'Every RNGD card is locked by another VM (/run/lock/polytime-rngd-*-vm.lock) or sits outside furiosa_rngd.\n' >&2
    exit 1
  fi
  if fuser /dev/rngd/* >/dev/null 2>&1; then
    printf 'A host process owns an RNGD node.\n' >&2
    exit 1
  fi
  prepare
  local device=/sys/bus/pci/devices/$card group status=0
  group=$(basename "$(readlink -f "$device/iommu_group")")
  modprobe vfio-pci
  trap 'serve_exit' EXIT
  trap 'serve_exit 129' HUP
  trap 'serve_exit 130' INT
  trap 'serve_exit 141' PIPE
  trap 'serve_exit 143' TERM
  if [[ $owner_pid =~ ^[0-9]+$ ]]; then
    (
      exec 20>&- 21>&- </dev/null >/dev/null 2>&1
      while kill -0 "$owner_pid" 2>/dev/null; do sleep 2; done
      kill -TERM $$
    ) &
    owner_watch_pid=$!
  fi
  owned=1
  printf 'vfio-pci' >"$device/driver_override"
  printf '%s' "$card" >"$host_driver/unbind"
  printf '%s' "$card" >"$vfio_driver/bind"
  [ "$(readlink -f "$device/driver")" = "$vfio_driver" ]
  [ -e "/dev/vfio/$group" ]
  printf 'POLYDOOM_RNGD_CARD=%s GROUP=%s KERNEL=%s GUEST_MEM=%s\n' "$card" "$group" "$kernel_release" "$guest_mem"

  reset_run_dir
  : >"$work/serve.log"
  printf '%s %s\n' "$card" "$(date -u +%FT%TZ)" >"$work/serving"
  # qemu and timeout take oom_score_adj 1000, so an OOM ends this VM first;
  # stdin is /dev/null, so qemu in timeout's process group stays off the tty.
  (
    echo 1000 >/proc/self/oom_score_adj
    exec timeout -k 10 "$run_seconds" qemu-system-x86_64 \
      -machine q35,accel=kvm,kernel-irqchip=split -cpu host \
      -m "$guest_mem" -smp 4 -nographic -no-reboot -nic none \
      -kernel "$kernel" -initrd "$initramfs" \
      -device intel-iommu,intremap=on,caching-mode=on \
      -device pcie-root-port,id=rngd-port-0,chassis=1,slot=1,port=1,pref64-reserve=128G \
      -device "vfio-pci,host=$card,bus=rngd-port-0" \
      -virtfs "local,path=$trace,mount_tag=trace,security_model=none,id=trace" \
      -virtfs "local,path=$stage,mount_tag=stage,security_model=none,readonly=on,id=stage" \
      -append 'console=ttyS0 panic=-1 rdinit=/init intel_iommu=on'
  ) >"$work/serve.log" 2>&1 </dev/null &
  vm_pid=$!
  tail -n +1 -f --pid="$vm_pid" "$work/serve.log" </dev/null &
  tail_pid=$!
  wait "$vm_pid" || status=$?
  vm_pid=
  # The card goes back before serve writes anything more.
  local restore_status=0
  restore_card || restore_status=$?
  set -e
  trap 'serve_exit' EXIT
  trap 'serve_exit 129' HUP
  trap 'serve_exit 130' INT
  trap 'serve_exit 141' PIPE
  trap 'serve_exit 143' TERM
  grep -a '^POLYDOOM_RNGD_EXIT rc=' "$work/serve.log" || printf 'POLYDOOM_RNGD_EXIT rc=absent (qemu status %s)\n' "$status"
  # PNGs after the VM exits: the last RUN/frame, plus the runner's shots.
  snap "$trace/rngd-last.png" || true
  chmod -R a+rX "$trace"
  ls -la "$trace" "$trace/shots"
  [ "$restore_status" = 0 ]
  grep -aq '^POLYDOOM_RNGD_EXIT rc=0' "$work/serve.log"
  printf 'POLYDOOM_RNGD_SERVED log=%s frames=%s\n' "$work/serve.log" "$trace"
}

# --- watch: NPU frames on the player's X11 screen ----------------------------

watch() {
  if [ -z "${DISPLAY:-}" ]; then
    printf 'DISPLAY is empty: log in with ssh -Y -C %s and run watch again.\n' "$remote" >&2
    exit 1
  fi
  [ -x "$wasm_direct" ] || {
    printf '%s is absent: stage it with polydoom.sh rngd-stage.\n' "$wasm_direct" >&2
    exit 1
  }
  # The runtime's lane settings, as play.sh sets them.
  case $(basename "$(readlink -f "$wasm_direct")") in
    wasm-direct-llvm*)
      export POLYTIME_EMITTER=llvm
      export POLYTIME_LLVM_AOT_CACHE=${POLYTIME_LLVM_AOT_CACHE:-$stage/llvmaot-cache} ;;
  esac
  local wait_s=${POLYDOOM_RNGD_WATCH_WAIT:-600} i dir
  if [ ! -e "$work/serving" ]; then
    printf 'waiting up to %s s for serve (sudo %s serve) ...\n' "$wait_s" "$0"
    for ((i = 0; i < wait_s; i++)); do
      [ -e "$work/serving" ] && break
      sleep 1
    done
  fi
  [ -w "$run_dir/input" ] && [ -r "$run_dir/frame" ] || {
    printf '%s/{frame,input} are absent or read-only: serve prepares them.\n' "$run_dir" >&2
    exit 1
  }
  dir=$(mktemp -d "/tmp/polydoom-watch-${USER:-user}.XXXXXX")
  printf '%s\n' "-polydoom-watch $run_dir -display ${DISPLAY:-} -xauth ${XAUTHORITY:-$HOME/.Xauthority} -polydoom-scale ${POLYDOOM_WATCH_SCALE:-2} ${POLYDOOM_WATCH_ARGS:-}" >"$dir/polydoom.args"
  printf 'watch: %s serving %s with %s; keys and mouse go to the NPU run (F10 then Y quits the game)\n' \
    "$(cat "$work/serving" 2>/dev/null || echo 'no card')" "$run_dir" "$(readlink -f "$wasm_direct")"
  cd "$dir"
  exec "$wasm_direct" run --namespace polydoom --name play "$poly"
}

case ${1:-} in
  stage) stage_remote ;;
  prepare) [ "$(id -u)" = 0 ]; take_serve_lock; prepare ;;
  serve) serve ;;
  watch) watch ;;
  snap) snap "${2:-}" ;;
  *) printf 'Usage: %s {stage|prepare|serve|watch|snap [OUT.png]}\n' "$0" >&2; exit 2 ;;
esac
