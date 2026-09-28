#!/usr/bin/env bash
set -Eeuo pipefail

# Dedicated two-card Linux KVM/VFIO workflow for own-driver peer DMA.
work=/mnt/build/peer-pdma-9d-e3-vm
module_image=${RNGD_PEER_MODULE_IMAGE:-$work/stage/furiosa_rngd.ko}
probe_image=${RNGD_PEER_PROBE_IMAGE:-$work/stage/probe-peer-dma}
kernel=/mnt/build/custom-gpt-oss-vm/vmlinuz-7.0.0-30-generic
cards=(0000:9d:00.0 0000:e3:00.0)
host_driver=/sys/bus/pci/drivers/furiosa_rngd
vfio_driver=/sys/bus/pci/drivers/vfio-pci
declare -a bound=()
vm_pid=

[[ $(id -u) == 0 ]]

prepare() {
  local root=$work/root
  mkdir -p "$root/bin" "$root/proc" "$root/sys" "$root/dev" "$work/stage"
  cp /usr/bin/busybox "$root/bin/busybox"
  for name in sh mount insmod poweroff; do ln -sfn busybox "$root/bin/$name"; done
  cp "$module_image" "$root/furiosa_rngd.ko"
  cp "$probe_image" "$root/probe-peer-dma"
  cat >"$root/init" <<'GUEST_INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
if insmod /furiosa_rngd.ko; then
  echo PEER_DRIVER_BOUND
else
  echo PEER_DRIVER_LOAD_ERROR
  poweroff -f
fi
if /probe-peer-dma; then
  echo PEER_PROBE_RC=0
else
  echo PEER_PROBE_RC=1
fi
poweroff -f
GUEST_INIT
  chmod +x "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$work/initramfs.cpio.gz")
  sha256sum "$module_image" "$probe_image" "$work/initramfs.cpio.gz"
}

restore() {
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
    for _ in {1..100}; do
      [[ ! -e /dev/vfio/$group ]] || ! fuser "/dev/vfio/$group" >/dev/null 2>&1 && break
      sleep 0.1
    done
    if [[ -e /dev/vfio/$group ]] && fuser "/dev/vfio/$group" >/dev/null 2>&1; then
      printf 'PEER_HOST_VFIO_BUSY %s\n' "$card" >&2
      status=1
      continue
    fi
    if [[ $(readlink -f "$device/driver") == "$vfio_driver" ]]; then
      printf '%s' "$card" >"$vfio_driver/unbind"
    fi
    printf '\n' >"$device/driver_override"
    if [[ ! -L $device/driver ]]; then printf '%s' "$card" >"$host_driver/bind"; fi
    if [[ $(readlink -f "$device/driver") == "$host_driver" ]]; then
      printf 'PEER_HOST_DRIVER_RESTORED %s\n' "$card"
    else
      status=1
    fi
  done
  exit "$status"
}

run() {
  local card device group index
  [[ -f $kernel && -f $work/initramfs.cpio.gz ]]
  exec 9>/run/lock/polytime-rngd-9d-e3-peer-vm.lock
  flock -n 9
  modprobe vfio-pci
  for card in "${cards[@]}"; do
    device=/sys/bus/pci/devices/$card
    [[ $(readlink -f "$device/driver") == "$host_driver" ]]
    [[ $(<"$device/driver_override") == '(null)' ]]
    group=$(basename "$(readlink -f "$device/iommu_group")")
    [[ $(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l) == 1 ]]
    [[ ! -e /dev/vfio/$group ]] || ! fuser "/dev/vfio/$group" >/dev/null 2>&1
  done
  trap restore EXIT INT TERM
  for card in "${cards[@]}"; do
    device=/sys/bus/pci/devices/$card
    printf 'vfio-pci' >"$device/driver_override"
    bound+=("$card")
    printf '%s' "$card" >"$host_driver/unbind"
    printf '%s' "$card" >"$vfio_driver/bind"
    [[ $(readlink -f "$device/driver") == "$vfio_driver" ]]
  done
  qemu-system-x86_64 \
    -machine q35,accel=kvm,kernel-irqchip=split -cpu host -m 8G -smp 8 \
    -nographic -no-reboot -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
    -append 'console=ttyS0 panic=-1 rdinit=/init' \
    -device pcie-root-port,id=peer-port-0,chassis=1,slot=1,port=1,pref64-reserve=128G \
    -device vfio-pci,host=0000:9d:00.0,bus=peer-port-0 \
    -device pcie-root-port,id=peer-port-1,chassis=2,slot=2,port=2,pref64-reserve=128G \
    -device vfio-pci,host=0000:e3:00.0,bus=peer-port-1 \
    >"$work/boot.log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid"
  vm_pid=
  grep -q 'PEER_PROBE_RC=0' "$work/boot.log"
}

case ${1:-} in
  prepare) prepare ;;
  run) run ;;
  *) printf 'usage: %s prepare|run\n' "$0" >&2; exit 2 ;;
esac
