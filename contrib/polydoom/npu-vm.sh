#!/usr/bin/env bash
set -Eeuo pipefail

# polydoom on a real RNGD card: one `wasm-direct run --namespace polydoom --name play` inside a VFIO/KVM Linux
# guest on the NPU node. `play.sh --npu device` runs serve beside its watch window.
#
#   prepare  (node, root) guest initramfs: busybox, 9p modules, init
#   serve    (node, root) a polylogy lease of free cards in VFIO mode, the lease's VM, then the release
#
# polylogy performs every hardware change: the lease takes free RNGD functions (unbound, on vfio-pci with a
# closed group, or served idle by their module), hands them to vfio-pci, starts the VM with one root port per card
# reserving its BAR window, memory and vCPUs on their NUMA node and SMBIOS uuid = lease id, and the release stops the
# VM and returns every function to its previous binding. The class comes from `polytime-npu-claim --class`.
#
# The guest userland is the node's own root, mounted read-only over 9p at /hostroot and entered with chroot,
# so the runtime, its linker (cc), the .poly and the WAD keep their node paths. The trace directory
# $work/trace is mounted read-write over its node path. Inside the chroot the init runs
#   cd $trace/run && POLYTIME_NPU=device POLYTIME_EMITTER=llvm $runtime run --namespace polydoom --name $work_name $poly
# with the default eDMA (io-uring). RUN/polydoom.args carries -polydoom-files, so frames go to RUN/frame and
# keys come from RUN/input. The runtime claims the passed-through cards through its own polylogy lease inside
# the guest (the own furiosa_rngd.ko beside it, kernel $kernel_release) and offloads the guest's NPU-marked
# entries. serve writes the RUN/frame end word 0x200 | exit code once the VM ends, which closes the watch
# window.
#
# Environment: POLYDOOM_NPU_RUNTIME [$here/wasm-direct-npu], _POLY [$here/polydoom_guest.poly], _WORK [play]
#   (the work name; bench runs -polydoom-bench), _ENV (extra NAME=VALUE words for the runtime),
#   _IWAD [$here/doom1.wad], _ARGS [-warp 1 1] (DOOM arguments after -iwad), _SAVES (savegame directory copied
#   into RUN/.savegame), _OWNER_PID (serve stops once that process is gone), _RUN_SECONDS [3600],
#   _GUEST_MEM [8G], _CPUS [16], _MEM_MARGIN_MIB [2048], _KERNEL_RELEASE [7.0.0-30-generic],
#   _VM_ROOT [/mnt/build/polydoom/vm] (vmlinuz-$kernel_release, modules/{netfs,9pnet,9pnet_virtio,9p}.ko, work/),
#   _REQUEST [1] (the cards the run asks for), _CONTROL [$here/polylogy_control.poly] (the polylogy/control
#   work), _CLAIM [$here/polytime-npu-claim] (the class source), _MKDIR_LOCKS (mkdir-protocol lock directories
#   other tools take on these cards, added to the class).

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
node_root=${POLYDOOM_NPU_VM_ROOT:-/mnt/build/polydoom/vm}
work=$node_root/work
trace=$work/trace
run_dir=$trace/run
cache=$trace/cache
log=$trace/wasm-direct.log
initramfs=$work/initramfs.cpio.gz

runtime=$(readlink -f "${POLYDOOM_NPU_RUNTIME:-$here/wasm-direct-npu}")
module=$(dirname "$runtime")/furiosa_rngd.ko
poly=$(readlink -f "${POLYDOOM_NPU_POLY:-$here/polydoom_guest.poly}")
iwad=$(readlink -f "${POLYDOOM_NPU_IWAD:-$here/doom1.wad}")
doom_args=${POLYDOOM_NPU_ARGS--warp 1 1}
work_name=${POLYDOOM_NPU_WORK:-play}
runtime_env=${POLYDOOM_NPU_ENV:-}
saves=${POLYDOOM_NPU_SAVES:-}
owner_pid=${POLYDOOM_NPU_OWNER_PID:-}
run_seconds=${POLYDOOM_NPU_RUN_SECONDS:-3600}
guest_mem=${POLYDOOM_NPU_GUEST_MEM:-8G}
cpus=${POLYDOOM_NPU_CPUS:-16}
# serve keeps this much MemAvailable free beside the VM, in MiB.
mem_margin_mib=${POLYDOOM_NPU_MEM_MARGIN_MIB:-2048}
kernel_release=${POLYDOOM_NPU_KERNEL_RELEASE:-7.0.0-30-generic}
kernel=$node_root/vmlinuz-$kernel_release
module_source=$node_root/modules
request_cards=${POLYDOOM_NPU_REQUEST:-1}
control=$(readlink -f "${POLYDOOM_NPU_CONTROL:-$here/polylogy_control.poly}")
claim_tool=$(readlink -f "${POLYDOOM_NPU_CLAIM:-$here/polytime-npu-claim}")
mkdir_locks=${POLYDOOM_NPU_MKDIR_LOCKS:-}

# One polylogy/control call: the JSON call on standard input, its `ok` answer on standard output; a refusal
# prints its kind and words on standard error and fails.
polylogy() {
  local answer
  answer=$(printf '%s' "$1" | "$runtime" run --edma-kind blocking --namespace polylogy --name control "$control" | cat)
  if jq -e 'has("ok")' <<<"$answer" >/dev/null 2>&1; then
    jq -c '.ok' <<<"$answer"
  else
    printf 'polylogy: %s\n' "$(jq -r '.error | "\(.kind): \(.message)"' <<<"$answer" 2>/dev/null || printf '%s' "$answer")" >&2
    return 1
  fi
}

# The RNGD class with the mkdir-protocol locks of this node.
rngd_class() {
  "$claim_tool" --class | jq -c --arg locks "$mkdir_locks" \
    '.external_locks += [$locks | split(" ")[] | select(length > 0) | {path: ., protocol: "mkdir"}]'
}

# --- prepare: the guest initramfs --------------------------------------------

prepare() {
  [ "$(id -u)" = 0 ]
  local file name root=$work/root
  for file in "$kernel" "$runtime" "$module" "$poly" "$iwad"; do
    [ -r "$file" ] || { printf 'input %s is absent\n' "$file" >&2; exit 1; }
  done
  [[ $(modinfo -F vermagic "$module") == "$kernel_release "* ]] ||
    { printf '%s carries a vermagic other than %s\n' "$module" "$kernel_release" >&2; exit 1; }
  mkdir -p "$work" "$trace"
  rm -rf "$root"
  mkdir -p "$root/bin" "$root/modules" "$root/proc" "$root/sys" "$root/dev" "$root/tmp" \
    "$root/hostroot" "$root/trace"
  cp /usr/bin/busybox "$root/bin/busybox"
  for name in sh mount insmod mkdir chroot poweroff; do
    ln -sfn busybox "$root/bin/$name"
  done
  : >"$root/modules.list"
  for name in netfs 9pnet 9pnet_virtio 9p; do
    [ -r "$module_source/$name.ko" ] || { printf 'module %s is absent\n' "$module_source/$name.ko" >&2; exit 1; }
    cp "$module_source/$name.ko" "$root/modules/$name.ko"
    printf '/modules/%s.ko\n' "$name" >>"$root/modules.list"
  done

  cat >"$root/init" <<GUEST_INIT
#!/bin/sh
set -u
export PATH=/bin
(
  set -e
  mount -t proc proc /proc
  mount -t sysfs sysfs /sys
  mount -t devtmpfs devtmpfs /dev
  mount -t tmpfs -o size=4G tmpfs /tmp
  while read -r module; do insmod "\$module"; done </modules.list
  mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144,ro hostroot /hostroot
  mount -t 9p -o trans=virtio,version=9p2000.L,cache=none,msize=262144 trace /trace
  mkdir -p /dev/shm /tmp/home /tmp/cache
  for point in proc sys dev tmp; do mount --bind /\$point /hostroot/\$point; done
  mount -t tmpfs -o size=1G tmpfs /hostroot/dev/shm
  mount -t tmpfs -o size=64M tmpfs /hostroot/run
  mount --bind /trace /hostroot$trace
)
status=\$?
if [ "\$status" = 0 ]; then
  echo POLYDOOM_NPU_VM_READY
  chroot /hostroot /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \\
    HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache POLYTIME_NPU=device POLYTIME_EMITTER=llvm \\
    POLYTIME_LLVM_AOT_CACHE=$cache/llvmaot POLYTIME_FXB_CACHE=$cache/fxb $runtime_env \\
    /bin/sh -c 'cd "\$1" && exec "\$2" run --namespace polydoom --name "\$4" "\$3"' polydoom-npu \\
    '$run_dir' '$runtime' '$poly' '$work_name' >>/trace/wasm-direct.log 2>&1
  status=\$?
fi
echo "POLYDOOM_NPU_EXIT rc=\$status"
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  printf 'POLYDOOM_NPU_PREPARED initramfs=%s kernel=%s runtime=%s poly=%s\n' "$initramfs" "$kernel" "$runtime" "$poly"
}

# --- serve: one lease, one run -----------------------------------------------

lease=
card=
vm_pid=
serial=
tail_pid=
owner_watch_pid=

# Releases the lease: polylogy stops its VM and returns every card to its previous binding. It runs to its
# end with INT, TERM, HUP and PIPE ignored, keeps set +e, and a repeated call returns at once, so the normal
# path, the EXIT trap and every signal trap call it. The status is 0 when the release succeeds.
release_lease() {
  trap '' INT TERM HUP PIPE
  set +e
  local status=0 report
  if [[ -n $owner_watch_pid ]]; then
    kill "$owner_watch_pid" 2>/dev/null
    wait "$owner_watch_pid" 2>/dev/null
    owner_watch_pid=
  fi
  rm -f "$work/serving"
  if [[ -n $lease ]]; then
    if report=$(polylogy "$(jq -cn --arg lease "$lease" '{op: "release", lease: $lease}')"); then
      printf 'POLYLOGY_RELEASED %s %s\n' "$lease" \
        "$(jq -c '[.outcomes[] | select(.changed) | .action] | length' <<<"$report") changes"
      lease=
    else
      printf 'POLYLOGY_RELEASE_FAILED %s\n' "$lease" >&2
      status=1
    fi
  fi
  vm_pid=
  if [[ -n $tail_pid ]]; then
    kill "$tail_pid" 2>/dev/null
    wait "$tail_pid" 2>/dev/null
    tail_pid=
  fi
  return "$status"
}

# Trap handler: release, then exit with the signal's status (or the exit's).
serve_exit() {
  local status=${1:-$?}
  trap '' INT TERM HUP PIPE
  trap - EXIT
  release_lease || status=1
  exit "$status"
}

serve_traps() {
  trap 'serve_exit' EXIT
  trap 'serve_exit 129' HUP
  trap 'serve_exit 130' INT
  trap 'serve_exit 141' PIPE
  trap 'serve_exit 143' TERM
}

# Fresh run directory: the frame with its end word and the input ring, owned by
# the account that called sudo, the IWAD link, the arguments and the savegames.
reset_run_dir() {
  rm -rf "$run_dir" "$log"
  mkdir -p "$run_dir/.savegame" "$cache"
  head -c 65036 /dev/zero >"$run_dir/frame"
  head -c 516 /dev/zero >"$run_dir/input"
  ln -s "$iwad" "$run_dir/$(basename "$iwad")"
  printf '%s\n' "-iwad $(basename "$iwad") $doom_args -polydoom-files" | tr -s ' ' >"$run_dir/polydoom.args"
  if [[ -n $saves && -d $saves ]]; then
    find "$saves" -maxdepth 1 -name 'doomsav*.dsg' -exec cp {} "$run_dir/.savegame/" \;
  fi
  : >"$log"
  chmod 755 "$trace" "$run_dir" "$run_dir/.savegame"
  chmod 644 "$log"
  chmod 666 "$run_dir/frame" "$run_dir/input"
  if [[ ${SUDO_UID:-} =~ ^[0-9]+$ && ${SUDO_GID:-} =~ ^[0-9]+$ ]]; then
    chown "$SUDO_UID:$SUDO_GID" "$run_dir/frame" "$run_dir/input"
  fi
}

# The RUN/frame end word 0x200 | exit code of the VM's run, when the word still reads 0.
mark_end() {
  local frame=$run_dir/frame rc word
  rc=$(grep -ao 'POLYDOOM_NPU_EXIT rc=[0-9]*' "$serial" | tail -n 1 | cut -d= -f2 || true)
  rc=${rc:-$1}
  word=$(od -An -tu4 -j 65032 -N4 "$frame" 2>/dev/null | tr -d ' \n')
  [[ -z $word || $word == 0 ]] || return 0
  word=$((0x200 | (rc & 0xff)))
  printf "$(printf '\\%03o\\%03o\\000\\000' $((word & 255)) $((word >> 8 & 255)))" |
    dd of="$frame" bs=1 seek=65032 conv=notrunc status=none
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
  local need_mib avail_mib
  need_mib=$(($(guest_mem_mib) + mem_margin_mib))
  avail_mib=$(($(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) / 1024))
  if ((avail_mib < need_mib)); then
    printf 'MemAvailable %s MiB is below guest memory %s + %s MiB margin: the VM stays off.\n' \
      "$avail_mib" "$guest_mem" "$mem_margin_mib" >&2
    exit 1
  fi
  prepare
  local class report spec started status=0 began
  class=$(rngd_class)
  serve_traps
  if [[ $owner_pid =~ ^[0-9]+$ ]]; then
    (
      exec 21>&- </dev/null >/dev/null 2>&1
      while kill -0 "$owner_pid" 2>/dev/null; do sleep 2; done
      kill -TERM $$
    ) &
    owner_watch_pid=$!
  fi
  if ! report=$(polylogy "$(jq -cn --argjson class "$class" --argjson count "$request_cards" --argjson pid $$ \
      '{op: "acquire", class: $class, holder: "polydoom npu-vm.sh", pid: $pid,
        demand: {class: $class.name, request: $count, limit: $count, mode: "vfio"}}')"); then
    printf 'polylogy grants zero RNGD cards for %s requested: the VM stays off.\n' "$request_cards" >&2
    exit 1
  fi
  lease=$(jq -r '.lease.id' <<<"$report")
  card=$(jq -r '[.lease.devices | sort_by(.ordinal)[] | .bdf] | join(",")' <<<"$report")
  spec=$(jq -cn --arg kernel "$kernel" --arg initrd "$initramfs" --argjson mib "$(guest_mem_mib)" \
    --argjson cpus "$cpus" --arg trace "$trace" \
    '{memoryMib: $mib, vcpus: $cpus, iommu: true, kernel: $kernel, initrd: $initrd,
      append: "console=ttyS0 panic=-1 rdinit=/init intel_iommu=on pci=realloc",
      extra: ["-no-reboot", "-nic", "none",
        "-virtfs", "local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot",
        "-virtfs", ("local,path=" + $trace + ",mount_tag=trace,security_model=none,id=trace")]}')
  reset_run_dir
  : >"$work/serve.log"
  printf 'POLYDOOM_NPU_LEASE=%s CARDS=%s KERNEL=%s GUEST_MEM=%s CPUS=%s\n' "$lease" "$card" "$kernel_release" \
    "$guest_mem" "$cpus"
  started=$(polylogy "$(jq -cn --arg lease "$lease" --argjson spec "$spec" '{op: "vm", lease: $lease, spec: $spec}')")
  vm_pid=$(jq -r '.vm.pid' <<<"$started")
  serial=$(jq -r '.vm.files.serial' <<<"$started")
  # qemu takes oom_score_adj 1000, so an OOM ends this VM first.
  echo 1000 >"/proc/$vm_pid/oom_score_adj" 2>/dev/null || true
  printf '%s %s %s\n' "$card" "$lease" "$(date -u +%FT%TZ)" >"$work/serving"
  printf 'POLYDOOM_NPU_VM pid=%s numa=%s vcpus=%s serial=%s\n' "$vm_pid" "$(jq -r '.vm.numa' <<<"$started")" \
    "$(jq -r '.vm.vcpus' <<<"$started")" "$serial"
  tail -n +1 -F --pid="$vm_pid" "$serial" </dev/null 2>/dev/null | tee -a "$work/serve.log" &
  tail_pid=$!
  began=$SECONDS
  while kill -0 "$vm_pid" 2>/dev/null; do
    if ((SECONDS - began >= run_seconds)); then
      printf 'POLYDOOM_NPU_RUN_SECONDS %s reached: polylogy stops the VM\n' "$run_seconds"
      polylogy "$(jq -cn --arg lease "$lease" '{op: "vm-stop", lease: $lease}')" >/dev/null || status=1
      break
    fi
    sleep 1
  done
  sleep 1
  mark_end "$status" || true
  # The cards go back before serve writes anything more.
  local release_status=0
  release_lease || release_status=$?
  set -e
  serve_traps
  grep -a '^POLYDOOM_NPU_EXIT rc=' "$serial" || printf 'POLYDOOM_NPU_EXIT rc=absent\n'
  chmod -R a+rX "$run_dir"
  [ "$release_status" = 0 ]
  grep -aq '^POLYDOOM_NPU_EXIT rc=0' "$serial"
  printf 'POLYDOOM_NPU_SERVED log=%s run=%s\n' "$serial" "$run_dir"
}

case ${1:-} in
  prepare) [ "$(id -u)" = 0 ]; take_serve_lock; prepare ;;
  serve) serve ;;
  *) printf 'Usage: %s {prepare|serve}\n' "$0" >&2; exit 2 ;;
esac
