#!/usr/bin/env bash
set -Eeuo pipefail

# One RNGD PCI function and the installed Furiosa driver run inside Linux KVM.
work=/mnt/build/official-qwen-9d-original-vm
model=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct
kernel_release=7.0.0-30-generic
kernel_image=/mnt/build/custom-gpt-oss-vm/vmlinuz-$kernel_release
module_image=$work/furiosa_rngd-7.0.ko
retire_module=/mnt/build/custom-gpt-oss-vm/stage/furiosa_rngd.ko
retire_tool=$work/rngd-vm-probe
module_source=/mnt/build/custom-gpt-oss-vm/stage/modules
card=0000:9d:00.0
host_driver=/sys/bus/pci/drivers/furiosa_rngd
vfio_driver=/sys/bus/pci/drivers/vfio-pci

[[ $(id -u) == 0 ]]

prepare() {
  local root=$work/root module
  mkdir -p "$work/trace" "$root/bin" "$root/modules" "$root/proc" \
    "$root/sys" "$root/dev" "$root/tmp" "$root/run" "$root/hostroot" \
    "$root/trace" "$root/lib/firmware"
  cp /usr/bin/busybox "$root/bin/busybox"
  for command in sh mount insmod rmmod mkdir cat grep ip chroot poweroff sleep; do
    ln -sfn busybox "$root/bin/$command"
  done
  : >"$root/modules.list"
  for module in netfs 9pnet 9pnet_virtio 9p; do
    cp "$module_source/$module.ko" "$root/modules/$module.ko"
    printf '/modules/%s.ko\n' "$module" >>"$root/modules.list"
  done
  cp "$module_image" "$root/modules/furiosa_rngd.ko"
  cp "$retire_module" "$root/modules/retire_rngd.ko"
  cp "$retire_tool" "$root/bin/rngd-vm-probe"
  cat >"$root/init" <<'GUEST_INIT'
#!/bin/sh
set -eu
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
while read -r module; do insmod "$module"; done </modules.list
mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 hostroot /hostroot
mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 trace /trace
mount --bind /hostroot/lib/firmware /lib/firmware
insmod /modules/retire_rngd.ko
/bin/rngd-vm-probe --retire
rmmod furiosa_rngd
echo OFFICIAL_QWEN_9D_ORIGINAL_PE_RETIRED
insmod /modules/furiosa_rngd.ko
test -c /dev/rngd/npu0mgmt
echo OFFICIAL_QWEN_9D_ORIGINAL_DRIVER_READY
/bin/busybox hostname "$(/bin/busybox cat /hostroot/etc/hostname)"
mount -t tmpfs -o size=4G tmpfs /tmp
mount -t tmpfs -o size=1G tmpfs /run
mkdir -p /tmp/home /tmp/cache /tmp/hf /dev/shm
mount -t tmpfs -o size=2G tmpfs /dev/shm
mount --bind /proc /hostroot/proc
mount --bind /sys /hostroot/sys
mount --bind /dev /hostroot/dev
mount --bind /tmp /hostroot/tmp
mount --bind /run /hostroot/run
mount --bind /trace /hostroot/mnt/build/official-qwen-9d-original-vm/trace
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
chroot /hostroot /usr/bin/furiosa-smi info
chroot /hostroot /usr/bin/env \
    HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache HF_HOME=/tmp/hf \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    /mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm serve \
    /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct \
    --served-model-name furiosa-ai/Qwen2.5-0.5B-Instruct \
    --host 0.0.0.0 --port 8000 --no-enable-jit-compilation &
server_pid=$!
ready=0
for i in $(/bin/busybox seq 1 120); do
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo OFFICIAL_QWEN_9D_ORIGINAL_SERVER_EARLY_EXIT
    break
  fi
  if chroot /hostroot /usr/bin/curl --noproxy '*' --silent --show-error --fail \
      --max-time 4 http://127.0.0.1:8000/v1/models \
      --output /dev/null 2>/dev/null; then
    ready=1
    break
  fi
  sleep 5
done
if [ "$ready" -eq 1 ]; then
  echo OFFICIAL_QWEN_9D_ORIGINAL_HTTP_READY
  if chroot /hostroot /usr/bin/timeout 10 /usr/bin/furiosa-smi ps; then
    echo OFFICIAL_QWEN_9D_ORIGINAL_SMI_PS_OK
  fi
  for i in $(/bin/busybox seq 1 360); do
    test -f /trace/stop && break
    kill -0 "$server_pid" 2>/dev/null || break
    sleep 5
  done
fi
kill -TERM "$server_pid" 2>/dev/null || true
sleep 5
kill -KILL "$server_pid" 2>/dev/null || true
echo OFFICIAL_QWEN_9D_ORIGINAL_SERVER_STOPPED
poweroff -f
GUEST_INIT
  chmod +x "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$work/initramfs.cpio.gz")
  sha256sum "$root/modules/furiosa_rngd.ko" "$work/initramfs.cpio.gz"
}

bound=0
vm_pid=
restore() {
  local status=$? device=/sys/bus/pci/devices/$card group
  trap - EXIT INT TERM
  set +e
  if [[ -n $vm_pid ]] && kill -0 "$vm_pid" 2>/dev/null; then
    kill -TERM "$vm_pid"
    wait "$vm_pid"
  fi
  if (( bound )); then
    group=$(basename "$(readlink -f "$device/iommu_group")")
    for _ in {1..50}; do
      [[ ! -e /dev/vfio/$group ]] || ! fuser "/dev/vfio/$group" >/dev/null 2>&1 && break
      sleep 0.1
    done
    if [[ -e /dev/vfio/$group ]] && fuser "/dev/vfio/$group" >/dev/null 2>&1; then
      printf 'OFFICIAL_QWEN_9D_ORIGINAL_HOST_VFIO_BUSY %s\n' "$card" >&2
      exit 1
    fi
    if [[ $(readlink -f "$device/driver") == "$vfio_driver" ]]; then
      printf '%s' "$card" >"$vfio_driver/unbind"
    fi
    printf '\n' >"$device/driver_override"
    if [[ ! -L $device/driver ]]; then
      printf '%s' "$card" >"$host_driver/bind"
    fi
    if [[ $(readlink -f "$device/driver") == "$host_driver" ]]; then
      printf 'OFFICIAL_QWEN_9D_ORIGINAL_HOST_DRIVER_RESTORED %s\n' "$card"
    else
      status=1
    fi
  fi
  exit "$status"
}

serve() {
  local device=/sys/bus/pci/devices/$card group
  [[ -f $kernel_image && -f $work/initramfs.cpio.gz ]]
  [[ -f $model/artifact.json && -f $model/binary_bundle.zip ]]
  [[ -x /mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm ]]
  [[ $(readlink -f "$device/driver") == "$host_driver" ]]
  [[ $(<"$device/driver_override") == '(null)' ]]
  group=$(basename "$(readlink -f "$device/iommu_group")")
  [[ $(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l) == 1 ]]
  if fuser /dev/rngd/npu0* >/dev/null 2>&1; then
    printf 'OFFICIAL_QWEN_9D_ORIGINAL_HOST_CARD_OWNED\n' >&2
    return 1
  fi
  exec 9>/run/lock/polytime-rngd-9d-vm.lock
  flock -n 9
  modprobe vfio-pci
  rm -f "$work/trace/stop"
  trap restore EXIT INT TERM
  printf 'vfio-pci' >"$device/driver_override"
  bound=1
  printf '%s' "$card" >"$host_driver/unbind"
  printf '%s' "$card" >"$vfio_driver/bind"
  [[ $(readlink -f "$device/driver") == "$vfio_driver" && -e /dev/vfio/$group ]]
  printf 'OFFICIAL_QWEN_9D_ORIGINAL_QEMU log=%s\n' "$work/serve.log"
  qemu-system-x86_64 \
    -machine 'q35,accel=kvm,kernel-irqchip=split' -cpu host -m 16G -smp 16 \
    -nographic -no-reboot -kernel "$kernel_image" -initrd "$work/initramfs.cpio.gz" \
    -append 'console=ttyS0 panic=-1 rdinit=/init' \
    -virtfs 'local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot' \
    -virtfs "local,path=$work/trace,mount_tag=trace,security_model=none,id=trace" \
    -netdev 'user,id=net0,hostfwd=tcp:127.0.0.1:18084-:8000' \
    -device 'virtio-net-pci,netdev=net0' \
    -device 'pcie-root-port,id=rngd-port-0,chassis=1,slot=1,port=1,pref64-reserve=128G' \
    -device "vfio-pci,host=$card,bus=rngd-port-0" \
    >"$work/serve.log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid"
  vm_pid=
  grep -q '^OFFICIAL_QWEN_9D_ORIGINAL_HTTP_READY' "$work/serve.log"
  grep -q '^OFFICIAL_QWEN_9D_ORIGINAL_SERVER_STOPPED' "$work/serve.log"
}

case ${1:-} in
  prepare) prepare ;;
  serve) serve ;;
  *) printf 'Usage: %s prepare|serve\n' "$0" >&2; exit 2 ;;
esac
