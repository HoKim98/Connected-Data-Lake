#!/usr/bin/env bash
set -Eeuo pipefail

# Execute the GPT-OSS guest's marked BF16 tile through wasm-direct run in a
# single-card VFIO Linux VM. This image contains the guest's own NPU request.

remote=${MARKER_VM_REMOTE:-furiosa-npu-sandbox}
remote_root=/mnt/build/polytime-gptoss-guest-marker-direct-vm
stage=$remote_root/stage
work=$remote_root/work
local_stage=/mnt/build/polytime-npu-work/gptoss-guest-marker-direct-stage
local_binary=/mnt/build/polytime-npu-work/target/debug/wasm-direct
local_image=/mnt/build/polytime-npu-work/gptoss-machine-bf16-components.poly
local_memory=/mnt/build/polytime-npu-work/gptoss-tile-current/guest-memory.bin
local_expected=/mnt/build/polytime-npu-work/gptoss-tile-current/expected-fp32.bin
local_task=/mnt/build/polytime-npu-work/gptoss-machine-bf16-components.rngd
kernel=/boot/vmlinuz-$(uname -r)
initramfs=$work/initramfs.cpio.gz

# polylogy selects and hands over the RNGD cards: one VFIO-mode lease of free cards of the class
# `polytime-npu-claim --class` names, through the polylogy/control work on the default eDMA; the
# release returns every card to its previous binding, and the ledger reclaims a lease whose holder
# process is gone once its TTL passes.
# Environment: POLYLOGY_RUNTIME [/mnt/build/polydoom/wasm-direct-npu], POLYLOGY_CONTROL
#   [/mnt/build/polydoom/polylogy_control.poly], POLYLOGY_CLAIM [/mnt/build/polydoom/polytime-npu-claim]
#   (the class source).
polylogy_runtime=${POLYLOGY_RUNTIME:-/mnt/build/polydoom/wasm-direct-npu}
polylogy_control=${POLYLOGY_CONTROL:-/mnt/build/polydoom/polylogy_control.poly}
polylogy_claim=${POLYLOGY_CLAIM:-/mnt/build/polydoom/polytime-npu-claim}
lease=
cards=()

# One polylogy/control call: the JSON call on standard input, its `ok` answer on standard output; a
# refusal prints its kind and words on standard error and fails.
polylogy() {
  local answer
  answer=$(printf '%s' "$1" | "$polylogy_runtime" run --namespace polylogy --name control "$polylogy_control" | cat)
  if jq -e 'has("ok")' <<<"$answer" >/dev/null 2>&1; then
    jq -c '.ok' <<<"$answer"
  else
    printf 'polylogy: %s\n' "$(jq -r '.error | "\(.kind): \(.message)"' <<<"$answer" 2>/dev/null || printf '%s' "$answer")" >&2
    return 1
  fi
}

# Leases COUNT free RNGD cards in VFIO mode for HOLDER and fills `lease` and `cards` in ring order;
# WANTED (addresses separated by spaces) narrows the grant to those cards.
polylogy_acquire() {
  local count=$1 holder=$2 wanted=${3:-} class exclude='[]' report
  class=$("$polylogy_claim" --class)
  if [[ -n $wanted ]]; then
    exclude=$(polylogy "$(jq -cn --argjson class "$class" '{op: "survey", class: $class}')" |
      jq -c --arg wanted "$wanted" '[.[].function.address] - ($wanted | split(" "))')
  fi
  report=$(polylogy "$(jq -cn --argjson class "$class" --argjson count "$count" --argjson pid $$ \
    --arg holder "$holder" --argjson exclude "$exclude" \
    '{op: "acquire", class: $class, holder: $holder, pid: $pid,
      demand: {class: $class.name, request: $count, limit: $count, mode: "vfio", exclude: $exclude}}')")
  lease=$(jq -r '.lease.id' <<<"$report")
  mapfile -t cards < <(jq -r '.lease.devices | sort_by(.ordinal)[] | .bdf' <<<"$report")
  printf 'POLYLOGY_LEASE %s CARDS %s\n' "$lease" "${cards[*]}"
}

# Returns the lease once the VM over its cards has ended; a repeated call returns at once.
polylogy_release() {
  [[ -n $lease ]] || return 0
  if polylogy "$(jq -cn --arg lease "$lease" '{op: "release", lease: $lease}')" >/dev/null; then
    printf 'POLYLOGY_RELEASED %s\n' "$lease"
    lease=
  else
    printf 'POLYLOGY_RELEASE_FAILED %s\n' "$lease" >&2
    return 1
  fi
}

verify_stage() {
  (cd "$stage" && sha256sum --check SHA256SUMS)
}

stage_remote() {
  for input in "$local_binary" "$local_image" "$local_memory" "$local_expected" "$local_task" \
      "$local_stage/furiosa-opt-bootloader.signed" \
      "$local_stage/furiosa-opt-firmware.bin"; do
    test -r "$input"
  done
  mkdir -p "$local_stage"
  cp "$local_binary" "$local_stage/wasm-direct"
  strip --strip-debug "$local_stage/wasm-direct"
  cp "$local_image" "$local_stage/marker.poly"
  cp "$local_memory" "$local_stage/guest-memory.bin"
  cp "$local_expected" "$local_stage/expected-fp32.bin"
  cp "$local_task" "$local_stage/expected.rngd"
  cp "$0" "$local_stage/run-gptoss-guest-marker-direct-vm.sh"
  chmod 755 "$local_stage/run-gptoss-guest-marker-direct-vm.sh"
  (
    cd "$local_stage"
    printf '%s  %s\n' \
      b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543 \
      furiosa-opt-bootloader.signed \
      f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486 \
      furiosa-opt-firmware.bin \
      fa42e358e99acd7ca72ec5121e8aaa11606bfe89655cb346fcfd06e29fc34232 \
      marker.poly \
      9feb591be85d322f73b68fff47ea0021e143b1c20deb663bb61966acf0aedab6 \
      guest-memory.bin \
      8210c71fc4b849c56a87696955bc9c3c18c5948c39d06448448ad8fce9a9c5cb \
      expected-fp32.bin \
      247a01e26ba2e68a8333357d6e04badff51d42e72f195e3534d75771809122d8 \
      expected.rngd | sha256sum --check
    sha256sum wasm-direct marker.poly guest-memory.bin expected-fp32.bin expected.rngd \
      furiosa-opt-bootloader.signed furiosa-opt-firmware.bin >SHA256SUMS
    sha256sum --check SHA256SUMS
  )
  ssh -o BatchMode=yes "$remote" "mkdir -p '$stage'"
  scp -q "$local_stage"/{wasm-direct,marker.poly,guest-memory.bin,expected-fp32.bin,expected.rngd,furiosa-opt-bootloader.signed,furiosa-opt-firmware.bin,SHA256SUMS,run-gptoss-guest-marker-direct-vm.sh} "$remote:$stage/"
  ssh -o BatchMode=yes "$remote" \
    "cd '$stage' && sha256sum --check SHA256SUMS && chmod 755 run-gptoss-guest-marker-direct-vm.sh && sudo -n '$stage/run-gptoss-guest-marker-direct-vm.sh' prepare"
  printf 'GPTOSS_GUEST_MARKER_STAGED remote=%s stage=%s\n' "$remote" "$stage"
}

copy_dynamic_libraries() {
  local binary=$1 root=$2 path
  while read -r path; do
    test -r "$path"
    cp -L --parents "$path" "$root"
  done < <(ldd "$binary" | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | sort -u)
}

prepare_remote() {
  verify_stage
  mkdir -p "$work"
  local root=$work/root module source target kind
  rm -rf "$root"
  mkdir -p "$root/bin" "$root/usr/bin" "$root/opt/marker" \
    "$root/modules" "$root/proc" "$root/sys" "$root/dev" "$root/tmp"
  cp /usr/bin/busybox "$root/bin/busybox"
  for applet in sh mount insmod cat basename dd cmp poweroff sha256sum; do
    ln -s busybox "$root/bin/$applet"
  done
  cp "$stage/wasm-direct" "$root/usr/bin/wasm-direct"
  chmod 755 "$root/usr/bin/wasm-direct"
  copy_dynamic_libraries "$stage/wasm-direct" "$root"
  cp "$stage/marker.poly" "$root/opt/marker/marker.poly"
  cp "$stage/guest-memory.bin" "$root/opt/marker/guest-memory.bin"
  cp "$stage/expected-fp32.bin" "$root/opt/marker/expected-fp32.bin"
  cp "$stage/expected.rngd" "$root/opt/marker/expected.rngd"
  cp "$stage/furiosa-opt-bootloader.signed" "$root/opt/marker/bootloader.signed"
  cp "$stage/furiosa-opt-firmware.bin" "$root/opt/marker/firmware.bin"
  : >"$root/modules.list"
  declare -A seen=()
  for module in iommufd irqbypass vfio vfio_iommu_type1 vfio-pci-core vfio-pci; do
    while read -r kind source _; do
      [[ $kind == insmod ]] || continue
      [[ -z ${seen[$source]+yes} ]] || continue
      seen[$source]=1
      target=$(basename "${source%.zst}")
      if [[ $source == *.zst ]]; then
        zstd -q -d -c "$source" >"$root/modules/$target"
      else
        cp "$source" "$root/modules/$target"
      fi
      printf '/modules/%s\n' "$target" >>"$root/modules.list"
    done < <(modprobe -D "$module")
  done
  cat >"$root/init" <<'GUEST_INIT'
#!/bin/sh
set -u
(
  set -e
  export PATH=/bin:/usr/bin
  mount -t proc proc /proc
  mount -t sysfs sysfs /sys
  mount -t devtmpfs devtmpfs /dev
  mount -t tmpfs -o size=32M tmpfs /tmp
  while read -r module; do insmod "$module"; done </modules.list
  NPU_PCI=
  for device in /sys/bus/pci/devices/*; do
    if [ "$(cat "$device/vendor")" = 0x1ed2 ] && \
        [ "$(cat "$device/device")" = 0x0001 ]; then
      NPU_PCI=$(basename "$device")
      break
    fi
  done
  test -n "$NPU_PCI"
  echo "GPTOSS_GUEST_MARKER_PCI $NPU_PCI"
  /usr/bin/wasm-direct build \
    --machine rngd --machine-record 7823 \
    --machine-register r0=0 --machine-register r1=64 \
    --machine-register r2=256 --machine-npu-guest-weights 256 \
    --machine-output /tmp/emitted.rngd \
    /opt/marker/marker.poly
  cmp /tmp/emitted.rngd /opt/marker/expected.rngd
  echo GPTOSS_GUEST_MARKER_BYTECODE
  /usr/bin/wasm-direct run \
    --machine rngd --machine-record 7823 \
    --machine-npu-pci "$NPU_PCI" \
    --machine-register r0=0 --machine-register r1=64 \
    --machine-register r2=256 --machine-npu-guest-weights 256 \
    --machine-memory /opt/marker/guest-memory.bin \
    --machine-memory-output /tmp/marker-output.bin \
    --machine-npu-bootloader /opt/marker/bootloader.signed \
    --machine-npu-firmware /opt/marker/firmware.bin \
    /opt/marker/marker.poly
  dd if=/tmp/marker-output.bin bs=1 skip=64 count=32 2>/dev/null | \
    cmp - /opt/marker/expected-fp32.bin
  echo GPTOSS_GUEST_MARKER_OUTPUT_FP32_BYTES
  dd if=/tmp/marker-output.bin bs=1 skip=64 count=32 2>/dev/null | \
    /bin/busybox od -An -tx1
  echo GPTOSS_GUEST_MARKER_OUTPUT_SHA256
  dd if=/tmp/marker-output.bin bs=1 skip=64 count=32 2>/dev/null | \
    sha256sum
  echo GPTOSS_GUEST_MARKER_VM_PASS
)
status=$?
echo "GPTOSS_GUEST_MARKER_VM_EXIT rc=$status"
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  sha256sum "$stage"/{wasm-direct,marker.poly,guest-memory.bin,expected-fp32.bin,expected.rngd,furiosa-opt-bootloader.signed,furiosa-opt-firmware.bin} "$initramfs" >"$work/inputs.sha256"
  printf 'GPTOSS_GUEST_MARKER_PREPARED initramfs=%s kernel=%s\n' "$initramfs" "$kernel"
}

vm_pid=
restore_card() {
  local status=$?
  trap - EXIT INT TERM
  set +e
  if [[ -n $vm_pid ]] && kill -0 "$vm_pid" 2>/dev/null; then
    kill -TERM "$vm_pid"
    wait "$vm_pid"
  fi
  polylogy_release || status=1
  exit "$status"
}

run_remote() {
  verify_stage
  test -r "$initramfs"
  test -r "$kernel"
  test "$(id -u)" = 0
  if fuser /dev/rngd/* >/dev/null 2>&1; then
    printf 'RNGD host node is in use.\n' >&2
    exit 1
  fi
  trap restore_card EXIT INT TERM
  polylogy_acquire 1 "$(basename "$0")"
  local card=${cards[0]} group
  group=$(basename "$(readlink -f "/sys/bus/pci/devices/$card/iommu_group")")
  test -e "/dev/vfio/$group"
  printf 'HOST_PCI=%s GROUP=%s KERNEL=%s\n' "$card" "$group" "$(uname -r)" >"$work/provenance.txt"
  qemu-system-x86_64 \
    -machine q35,accel=kvm,kernel-irqchip=split -cpu host \
    -m 2048 -smp 2 -nographic -no-reboot -nic none \
    -kernel "$kernel" -initrd "$initramfs" \
    -device intel-iommu,intremap=on,caching-mode=on \
    -device pcie-root-port,id=rngd-port-0 \
    -device "vfio-pci,host=$card,bus=rngd-port-0" \
    -append 'console=ttyS0 panic=-1 rdinit=/init intel_iommu=on' \
    >"$work/guest-marker.log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid"
  vm_pid=
  grep -q '^GPTOSS_GUEST_MARKER_VM_PASS' "$work/guest-marker.log"
  grep -q '^GPTOSS_GUEST_MARKER_BYTECODE' "$work/guest-marker.log"
  grep -q '^GPTOSS_GUEST_MARKER_VM_EXIT rc=0' "$work/guest-marker.log"
  printf 'GPTOSS_GUEST_MARKER_COMPLETE log=%s\n' "$work/guest-marker.log"
}

case ${1:-} in
  stage) stage_remote ;;
  prepare) prepare_remote ;;
  run) run_remote ;;
  *) printf 'Usage: %s {stage|prepare|run}\n' "$0" >&2; exit 2 ;;
esac
