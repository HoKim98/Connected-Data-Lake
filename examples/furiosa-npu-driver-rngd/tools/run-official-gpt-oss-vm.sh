#!/usr/bin/env bash
set -Eeuo pipefail

# Boot the installed FuriosaAI driver and SDK inside one four-card Linux VM.
# The host PCI functions return to their installed driver at VM exit.
work=/mnt/build/official-gpt-oss-vm
kernel_release=${RNGD_OFFICIAL_KERNEL_RELEASE:-6.8.0-136-generic}
kernel_image=${RNGD_OFFICIAL_KERNEL_IMAGE:-/boot/vmlinuz-$kernel_release}
initramfs=${RNGD_OFFICIAL_INITRAMFS:-$work/initramfs.cpio.gz}
module_image=${RNGD_OFFICIAL_MODULE_IMAGE:-}
module_source=${RNGD_OFFICIAL_MODULE_SOURCE:-}
serve_log=${RNGD_OFFICIAL_SERVE_LOG:-$work/serve.log}
model_disk=/mnt/build/custom-gpt-oss-vm/model.ext4
cards=(0000:9d:00.0 0000:9e:00.0 0000:e3:00.0 0000:e4:00.0)
host_driver=/sys/bus/pci/drivers/furiosa_rngd
vfio_driver=/sys/bus/pci/drivers/vfio-pci

[[ $(id -u) == 0 ]]

prepare() {
  local root=$work/root module
  mkdir -p "$work/stage/modules" "$work/trace" "$root/bin" "$root/modules" \
    "$root/proc" "$root/sys" "$root/dev" "$root/tmp" "$root/run" \
    "$root/hostroot" "$root/trace" "$root/lib/firmware"
  cp /usr/bin/busybox "$root/bin/busybox"
  for command in sh mount insmod mkdir cat grep ip chroot poweroff sleep; do
    ln -sfn busybox "$root/bin/$command"
  done
  : >"$root/modules.list"
  for module in netfs 9pnet 9pnet_virtio 9p; do
    if [[ -n $module_source ]]; then
      cp "$module_source/$module.ko" "$root/modules/$module.ko"
    else
      zstd -dc "$(modinfo -n "$module")" >"$root/modules/$module.ko"
    fi
    printf '/modules/%s.ko\n' "$module" >>"$root/modules.list"
  done
  if [[ -n $module_image ]]; then
    cp "$module_image" "$root/modules/furiosa_rngd.ko"
  else
    zstd -dc "$(modinfo -n furiosa_rngd)" >"$root/modules/furiosa_rngd.ko"
  fi
  cat >"$root/init" <<'GUEST_INIT'
#!/bin/sh
set -eu
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
while read -r module; do
  insmod "$module"
done </modules.list
mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 hostroot /hostroot
mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 trace /trace
for i in $(/bin/busybox seq 1 50); do
  test -b /dev/vda && break
  sleep 1
done
test -b /dev/vda
mount -t ext4 -o ro /dev/vda /hostroot/mnt/build/models/furiosa-ai/gpt-oss-120b
echo OFFICIAL_DRIVER_MODEL_DISK_READY
mount --bind /hostroot/lib/firmware /lib/firmware
insmod /modules/furiosa_rngd.ko
echo OFFICIAL_DRIVER_MODULE_LOADED
/bin/busybox hostname "$(/bin/busybox cat /hostroot/etc/hostname)"
mount -t tmpfs -o size=16G tmpfs /tmp
mount -t tmpfs -o size=2G tmpfs /run
mkdir -p /tmp/home /tmp/cache /tmp/hf /dev/shm /tmp/tiktoken-rs-cache
/bin/busybox cp \
  /hostroot/mnt/build/tiktoken-rs-cache/fb374d419588a4632f3f557e76b4b70aebbca790 \
  /tmp/tiktoken-rs-cache/fb374d419588a4632f3f557e76b4b70aebbca790
mount -t tmpfs -o size=8G tmpfs /dev/shm
mount --bind /proc /hostroot/proc
mount --bind /sys /hostroot/sys
mount --bind /dev /hostroot/dev
mount --bind /tmp /hostroot/tmp
mount --bind /run /hostroot/run
mount --bind /trace /hostroot/mnt/build/official-gpt-oss-vm/trace
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
mkdir -p /run/sshd
cat >/tmp/sshd_config <<'SSHD_CONFIG'
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile /run/sshd.pid
UsePAM no
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile /home/ubuntu/.ssh/authorized_keys
StrictModes no
PermitRootLogin no
AllowUsers ubuntu
Subsystem sftp /usr/lib/openssh/sftp-server
SSHD_CONFIG
chroot /hostroot /usr/sbin/sshd -D -e -f /tmp/sshd_config &
echo OFFICIAL_DRIVER_SSH_READY
chroot /hostroot /usr/bin/furiosa-smi info
echo OFFICIAL_DRIVER_FOUR_CARDS_READY
chroot /hostroot /usr/bin/env \
    HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache HF_HOME=/tmp/hf \
    TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 BIND_HOST=0.0.0.0 OFFICIAL_RELEASE=stable \
    /bin/bash /mnt/build/prepare-official-gpt-oss-120b.sh serve &
server_pid=$!
ready=0
for i in $(/bin/busybox seq 1 720); do
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo OFFICIAL_DRIVER_SERVER_EARLY_EXIT
    break
  fi
  if chroot /hostroot /usr/bin/curl --silent --show-error --fail \
      --max-time 4 http://127.0.0.1:8000/v1/models \
      --output /tmp/official-driver-models.json 2>/dev/null; then
    ready=1
    break
  fi
  sleep 5
done
if [ "$ready" -eq 1 ]; then
  echo OFFICIAL_DRIVER_HTTP_READY
  chroot /hostroot /usr/bin/furiosa-smi ps
  for i in $(/bin/busybox seq 1 720); do
    test -f /trace/stop && break
    kill -0 "$server_pid" 2>/dev/null || break
    sleep 5
  done
else
  echo OFFICIAL_DRIVER_HTTP_WAIT_COMPLETE
fi
kill -TERM "$server_pid" 2>/dev/null || true
sleep 5
kill -KILL "$server_pid" 2>/dev/null || true
echo OFFICIAL_DRIVER_SERVER_STOPPED
poweroff -f
GUEST_INIT
  chmod +x "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  sha256sum "$root/modules/furiosa_rngd.ko" "$initramfs"
}

bound=()
vm_pid=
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
    for _ in {1..50}; do
      [[ ! -e /dev/vfio/$group ]] || ! fuser "/dev/vfio/$group" >/dev/null 2>&1 && break
      sleep 0.1
    done
    if [[ -e /dev/vfio/$group ]] && fuser "/dev/vfio/$group" >/dev/null 2>&1; then
      printf 'OFFICIAL_HOST_VFIO_GROUP_BUSY %s %s\n' "$card" "$group" >&2
      status=1
      continue
    fi
    if [[ $(readlink -f "$device/driver") == "$vfio_driver" ]]; then
      printf '%s' "$card" >"$vfio_driver/unbind"
    fi
    printf '\n' >"$device/driver_override"
    if [[ ! -L $device/driver ]]; then
      printf '%s' "$card" >"$host_driver/bind"
    fi
    if [[ $(readlink -f "$device/driver") == "$host_driver" ]]; then
      printf 'OFFICIAL_HOST_DRIVER_RESTORED %s\n' "$card"
    else
      printf 'OFFICIAL_HOST_DRIVER_RESTORE_FAILED %s\n' "$card" >&2
      status=1
    fi
  done
  exit "$status"
}

run_vm() {
  local card device group index fd
  [[ -f $kernel_image && -f $initramfs && -f $model_disk ]]
  [[ $(stat -c %s "$model_disk") -ge 70000000000 ]]
  [[ -f /mnt/build/models/furiosa-ai/gpt-oss-120b/model.safetensors.index.json ]]
  [[ -f /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb ]]
  rm -f "$work/trace/stop"
  for card in "${cards[@]}"; do
    device=/sys/bus/pci/devices/$card
    [[ $(readlink -f "$device/driver") == "$host_driver" ]]
    [[ $(<"$device/driver_override") == '(null)' ]]
    group=$(basename "$(readlink -f "$device/iommu_group")")
    [[ $(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l) == 1 ]]
  done
  if fuser /dev/rngd/* >/dev/null 2>&1; then
    printf 'OFFICIAL_HOST_RNGD_OWNED\n' >&2
    return 1
  fi
  modprobe vfio-pci
  for index in "${!cards[@]}"; do
    card=${cards[$index]}
    fd=$((9 + index))
    eval "exec ${fd}>/run/lock/polytime-rngd-${card:5:2}-vm.lock"
    flock -n "$fd"
  done
  trap restore EXIT INT TERM
  for card in "${cards[@]}"; do
    device=/sys/bus/pci/devices/$card
    printf 'vfio-pci' >"$device/driver_override"
    bound+=("$card")
    printf '%s' "$card" >"$host_driver/unbind"
    printf '%s' "$card" >"$vfio_driver/bind"
    group=$(basename "$(readlink -f "$device/iommu_group")")
    [[ $(readlink -f "$device/driver") == "$vfio_driver" && -e /dev/vfio/$group ]]
  done
  local -a args=(
    -machine 'q35,accel=kvm,kernel-irqchip=split' -cpu host -m 104G -smp 16
    -nographic -no-reboot -kernel "$kernel_image" -initrd "$initramfs"
    -append 'console=ttyS0 panic=-1 rdinit=/init'
    -virtfs 'local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot'
    -virtfs "local,path=$work/trace,mount_tag=trace,security_model=none,id=trace"
    -netdev 'user,id=net0,hostfwd=tcp:127.0.0.1:18080-:8000,hostfwd=tcp:127.0.0.1:2223-:22'
    -device 'virtio-net-pci,netdev=net0'
    -drive "if=none,id=modeldisk,file=$model_disk,format=raw,readonly=on,cache=none"
    -device 'virtio-blk-pci,drive=modeldisk'
  )
  for index in "${!cards[@]}"; do
    args+=(-device "pcie-root-port,id=rngd-port-$index,chassis=$((index + 1)),slot=$((index + 1)),port=$((index + 1)),pref64-reserve=128G")
    args+=(-device "vfio-pci,host=${cards[$index]},bus=rngd-port-$index")
  done
  printf 'OFFICIAL_DRIVER_QEMU log=%s\n' "$serve_log"
  qemu-system-x86_64 "${args[@]}" >"$serve_log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid"
  vm_pid=
  grep -q '^OFFICIAL_DRIVER_HTTP_READY' "$serve_log"
  grep -q '^OFFICIAL_DRIVER_SERVER_STOPPED' "$serve_log"
}

case ${1:-} in
  prepare) prepare ;;
  serve) run_vm ;;
  *) printf 'Usage: %s prepare|serve\n' "$0" >&2; exit 2 ;;
esac
