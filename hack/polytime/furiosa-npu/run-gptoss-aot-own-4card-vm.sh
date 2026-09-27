#!/usr/bin/env bash
set -Eeuo pipefail

# Serve the identical GPT-OSS PolyASM image through four owned RNGD driver
# sessions inside a PCI passthrough VM.
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
work=/mnt/build/polytime-gptoss-aot-own-4card-vm
stage=$work/stage
local_stage=/mnt/build/polytime-npu-work/gptoss-aot-own-4card-stage
local_binary=${GPTOSS_AOT_BINARY:-/mnt/build/polytime-npu-work/wasm-direct-aot-npu-v23}
local_image=${GPTOSS_POLYASM_IMAGE:-/mnt/build/polytime-npu-work/gptoss-http-direct-mxfp4-prefetch-token4-v13.poly}
local_firmware=/mnt/build/polytime-npu-work/gptoss-guest-marker-direct-stage
local_module=${GPTOSS_OWN_MODULE:-/mnt/build/polytime-npu-work/furiosa_rngd-own-v16.ko}
model_disk=/mnt/build/custom-gpt-oss-vm/model.ext4
cards=(0000:9d:00.0 0000:9e:00.0 0000:e3:00.0 0000:e4:00.0)
host_driver=/sys/bus/pci/drivers/furiosa_rngd
vfio_driver=/sys/bus/pci/drivers/vfio-pci
kernel=${GPTOSS_OWN_KERNEL:-/mnt/build/vm/vmlinuz-7.0.0-30-generic}
initramfs=$work/initramfs.cpio.gz

stage_remote() {
  test -r "$local_binary"
  test -r "$local_image"
  test -r "$local_module"
  test -r "$local_firmware/furiosa-opt-bootloader.signed"
  test -r "$local_firmware/furiosa-opt-firmware.bin"
  mkdir -p "$local_stage"
  cp "$local_binary" "$local_stage/wasm-direct"
  strip --strip-debug "$local_stage/wasm-direct"
  cp "$local_image" "$local_stage/gpt-oss-120b.poly"
  cp "$local_firmware/furiosa-opt-bootloader.signed" "$local_stage/bootloader.signed"
  cp "$local_firmware/furiosa-opt-firmware.bin" "$local_stage/firmware.bin"
  cp "$local_module" "$local_stage/furiosa_rngd.ko"
  cp "$0" "$local_stage/run-aot-own-4card-vm.sh"
  chmod 755 "$local_stage/run-aot-own-4card-vm.sh"
  (cd "$local_stage" && sha256sum wasm-direct gpt-oss-120b.poly bootloader.signed firmware.bin furiosa_rngd.ko >SHA256SUMS)
  ssh -o BatchMode=yes "$remote" "mkdir -p '$stage'"
  scp -q "$local_stage"/{wasm-direct,gpt-oss-120b.poly,bootloader.signed,firmware.bin,furiosa_rngd.ko,SHA256SUMS,run-aot-own-4card-vm.sh} "$remote:$stage/"
  ssh -o BatchMode=yes "$remote" \
    "cd '$stage' && sha256sum --check SHA256SUMS && sudo -n env GPTOSS_OWN_KERNEL='$kernel' '$stage/run-aot-own-4card-vm.sh' prepare"
  printf 'GPTOSS_AOT_OWN_4CARD_STAGED remote=%s stage=%s\n' "$remote" "$stage"
}

copy_dynamic_libraries() {
  local binary=$1 root=$2 path
  while read -r path; do
    test -r "$path"
    cp -L --parents "$path" "$root"
  done < <(ldd "$binary" | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | sort -u)
}

prepare_remote() {
  (cd "$stage" && sha256sum --check SHA256SUMS)
  test -r "$model_disk"
  test -r "$kernel"
  local root=$work/root module source target kind
  rm -rf "$root"
  mkdir -p "$root/bin" "$root/usr/bin" "$root/opt/gptoss" \
    "$root/modules" "$root/proc" "$root/sys" "$root/dev" "$root/tmp" \
    "$root/mnt/build/models/furiosa-ai/gpt-oss-120b"
  cp /usr/bin/busybox "$root/bin/busybox"
  for applet in sh mount ip sleep poweroff insmod cat basename; do
    ln -s busybox "$root/bin/$applet"
  done
  cp "$stage/wasm-direct" "$root/usr/bin/wasm-direct"
  chmod 755 "$root/usr/bin/wasm-direct"
  copy_dynamic_libraries "$stage/wasm-direct" "$root"
  cp /usr/bin/x86_64-linux-gnu-ld "$root/usr/bin/ld"
  copy_dynamic_libraries /usr/bin/x86_64-linux-gnu-ld "$root"
  cat >"$root/usr/bin/cc" <<'AOT_LINKER'
#!/bin/sh
set -eu
test "$1" = -shared
test "$2" = -nostdlib
test "$3" = -Wl,-Bsymbolic
test "$4" = -Wl,-z,noexecstack
test "$5" = -Wl,-z,now
shift 5
exec /usr/bin/ld -shared -Bsymbolic -z noexecstack -z now "$@"
AOT_LINKER
  chmod 755 "$root/usr/bin/cc"
  cp "$stage/gpt-oss-120b.poly" "$root/opt/gptoss/gpt-oss-120b.poly"
  cp "$stage/bootloader.signed" "$root/opt/gptoss/bootloader.signed"
  cp "$stage/firmware.bin" "$root/opt/gptoss/firmware.bin"
  cp "$stage/furiosa_rngd.ko" "$root/modules/furiosa_rngd.ko"
  cat >"$root/init" <<'GUEST_INIT'
#!/bin/sh
set -eu
export PATH=/bin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=1G tmpfs /tmp
insmod /modules/furiosa_rngd.ko
for chip in 0 1 2 3; do test -c "/dev/rngd/npu${chip}mgmt"; done
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  test -b /dev/vda && break
  sleep 1
done
test -b /dev/vda
mount -t ext4 -o ro /dev/vda /mnt/build/models/furiosa-ai/gpt-oss-120b
echo GPTOSS_AOT_MODEL_MOUNTED
NPU_PCI=
NPU_COUNT=0
for device in /sys/bus/pci/devices/*; do
  if [ "$(cat "$device/vendor")" = 0x1ed2 ] && \
     [ "$(cat "$device/device")" = 0x0001 ]; then
    if [ -n "$NPU_PCI" ]; then NPU_PCI="$NPU_PCI,$(basename "$device")"; else NPU_PCI=$(basename "$device"); fi
    NPU_COUNT=$((NPU_COUNT + 1))
  fi
done
if /bin/busybox grep -q polytime_own_npu=1 /proc/cmdline; then
  test "$NPU_COUNT" -eq 4
  export POLYTIME_NPU_DRIVER_CHIPS=0,1,2,3
  export POLYTIME_NPU_PES=8
  export POLYTIME_NPU_BOOTLOADER=/opt/gptoss/bootloader.signed
  export POLYTIME_NPU_FIRMWARE=/opt/gptoss/firmware.bin
  export POLYTIME_NPU_BATCH8=1
  export POLYTIME_NPU_PE_LOOP=1
  export POLYTIME_NPU_CACHE_TASKS=1
  export POLYTIME_NPU_GROUPED_BATCH=1
  export POLYTIME_NPU_MXFP4_NEON_RESIDENT=1
  export POLYTIME_NPU_MXFP4_TOKEN4_RESIDENT=1
  export POLYTIME_NPU_MXFP4_NATIVE_COMPRESSED=1
  export POLYTIME_NPU_MXFP4_BATCH4=1
  export POLYTIME_NPU_MXFP4_ASSERT_SOURCE=1
  export POLYTIME_NPU_PROFILE=1
  if /bin/busybox grep -q polytime_npu_trace_every=1 /proc/cmdline; then
    export POLYTIME_NPU_TRACE_EVERY=1
  fi
  if /bin/busybox grep -q polytime_npu_verify_boundary=1 /proc/cmdline; then
    export POLYTIME_NPU_MXFP4_VERIFY_BOUNDARY=1
  fi
  echo "GPTOSS_AOT_OWN_DRIVER chips=0,1,2,3 pci=$NPU_PCI"
else
  echo GPTOSS_AOT_PORTABLE_CPU
fi
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
export POLYTIME_AOT_PROGRESS=1
export WASM_DIRECT_MAX_LOCAL_THREADS=1
echo GPTOSS_AOT_OWN_GATEWAY_READY
set +e
/usr/bin/wasm-direct gateway --edma-kind blocking --polytime-mode aot \
  --watcher-dir /opt/gptoss --addr 0.0.0.0:8000
status=$?
echo "GPTOSS_AOT_OWN_GATEWAY_EXIT rc=$status"
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  sha256sum "$stage"/{wasm-direct,gpt-oss-120b.poly,bootloader.signed,firmware.bin,furiosa_rngd.ko} "$initramfs" >"$work/inputs.sha256"
  printf 'GPTOSS_AOT_OWN_PREPARED initramfs=%s kernel=%s\n' "$initramfs" "$kernel"
}

bound=()
vm_pid=
restore_cards() {
  local status=$? card device group
  trap - EXIT INT TERM
  set +e
  if [[ -n $vm_pid ]] && kill -0 "$vm_pid" 2>/dev/null; then
    kill -TERM "$vm_pid"
    wait "$vm_pid"
  fi
  for card in "${bound[@]}"; do
    device=/sys/bus/pci/devices/$card
    group=$(basename "$(readlink -f "$device/iommu_group")")
    for _ in {1..50}; do
      [[ ! -e /dev/vfio/$group ]] || ! fuser "/dev/vfio/$group" >/dev/null 2>&1 && break
      sleep 0.1
    done
    if [[ $(readlink -f "$device/driver") == "$vfio_driver" ]]; then
      printf '%s' "$card" >"$vfio_driver/unbind"
    fi
    printf '\n' >"$device/driver_override"
    if [[ ! -L $device/driver ]]; then
      printf '%s' "$card" >"$host_driver/bind"
    fi
    if [[ $(readlink -f "$device/driver") != "$host_driver" ]]; then
      printf 'GPTOSS_AOT_OWN_RESTORE_FAILED %s\n' "$card" >&2
      status=1
    fi
  done
  exit "$status"
}

serve_remote() {
  test "$(id -u)" = 0
  (cd "$stage" && sha256sum --check SHA256SUMS)
  test -r "$initramfs"
  test -r "$model_disk"
  local card device group index
  local forward_port=${GPTOSS_OWN_FORWARD_PORT:-18053}
  local guest_log=${GPTOSS_OWN_LOG:-gateway.log}
  for card in "${cards[@]}"; do
    device=/sys/bus/pci/devices/$card
    test "$(<"$device/vendor")" = 0x1ed2
    test "$(<"$device/device")" = 0x0001
    test "$(readlink -f "$device/driver")" = "$host_driver"
    group=$(basename "$(readlink -f "$device/iommu_group")")
    test "$(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l)" = 1
  done
  exec 9>/run/lock/polytime-gptoss-aot-direct-4card.lock
  flock -n 9
  modprobe vfio-pci
  trap restore_cards EXIT INT TERM
  for card in "${cards[@]}"; do
    device=/sys/bus/pci/devices/$card
    printf 'vfio-pci' >"$device/driver_override"
    bound+=("$card")
    printf '%s' "$card" >"$host_driver/unbind"
    printf '%s' "$card" >"$vfio_driver/bind"
    test "$(readlink -f "$device/driver")" = "$vfio_driver"
    printf 'flr' >"$device/reset_method"
    printf '1' >"$device/reset"
  done
  local -a pci_args=()
  local trace_flag=
  if [[ ${GPTOSS_OWN_TRACE_EVERY:-0} == 1 ]]; then
    trace_flag=' polytime_npu_trace_every=1'
  fi
  if [[ ${GPTOSS_OWN_VERIFY_BOUNDARY:-0} == 1 ]]; then
    trace_flag+=' polytime_npu_verify_boundary=1'
  fi
  for index in "${!cards[@]}"; do
    pci_args+=(-device "pcie-root-port,id=rngd-port-$index,chassis=$((index + 1)),slot=$((index + 1)),port=$((index + 1)),pref64-reserve=128G")
    pci_args+=(-device "vfio-pci,host=${cards[$index]},bus=rngd-port-$index")
  done
  qemu-system-x86_64 \
    -machine q35,accel=kvm,kernel-irqchip=split -cpu host \
    -m 32G -smp 8 -nographic -no-reboot \
    -kernel "$kernel" -initrd "$initramfs" \
    -drive "if=none,id=modeldisk,file=$model_disk,format=raw,readonly=on,cache=none" \
    -device virtio-blk-pci,drive=modeldisk \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${forward_port}-:8000" \
    -device virtio-net-pci,netdev=net0 \
    -device intel-iommu,intremap=on,caching-mode=on \
    "${pci_args[@]}" \
    -append "console=ttyS0 panic=-1 rdinit=/init intel_iommu=on polytime_own_npu=1${trace_flag}" \
    >"$work/$guest_log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid"
  vm_pid=
}

case ${1:-} in
  stage) stage_remote ;;
  prepare) prepare_remote ;;
  serve) serve_remote ;;
  *) printf 'Usage: %s {stage|prepare|serve}\n' "$0" >&2; exit 2 ;;
esac
