#!/usr/bin/env bash
set -Eeuo pipefail

# Run the published BF16 Qwen graph through RNGD BARs, PLDA DMA and PE rings.
# The Linux guest binds only vfio-pci; rngd-qwen selects Session::open_virt.
remote=${RNGD_REMOTE:-furiosa-npu-sandbox}
work=/mnt/build/polytime-qwen-driverless-9d-vm
stage=$work/stage
model_disk=/mnt/build/polytime-qwen-large-9d-vm/model.ext4
card=0000:9d:00.0
host_driver=/sys/bus/pci/drivers/furiosa_rngd
vfio_driver=/sys/bus/pci/drivers/vfio-pci
kernel=/boot/vmlinuz-$(uname -r)
binary=${RNGD_9D_BINARY:-/mnt/build/connected-data-lake/target/debug/examples/rngd-qwen}

stage_remote() {
  test -x "$binary"
  ssh -o BatchMode=yes "$remote" "mkdir -p '$stage'"
  scp -q "$binary" "$remote:$stage/rngd-qwen"
  scp -q "$0" "$remote:$stage/run-qwen-driverless-model-9d-vm.sh"
  ssh -o BatchMode=yes "$remote" \
    "cp /mnt/build/polytime-qwen-aot-9e-vm/stage/bootloader.signed '$stage/bootloader.signed'; cp /mnt/build/polytime-qwen-aot-9e-vm/stage/firmware.bin '$stage/firmware.bin'; chmod 755 '$stage/run-qwen-driverless-model-9d-vm.sh'; sudo -n '$stage/run-qwen-driverless-model-9d-vm.sh' prepare"
}

copy_libraries() {
  local source=$1 root=$2 path
  while read -r path; do
    test -r "$path"
    cp -L --parents "$path" "$root"
  done < <(ldd "$source" | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | sort -u)
}

prepare() {
  test -x "$stage/rngd-qwen"
  test -r "$stage/bootloader.signed"
  test -r "$stage/firmware.bin"
  test -r "$model_disk"
  local root=$work/root module source target kind
  rm -rf "$root"
  mkdir -p "$root/bin" "$root/usr/bin" "$root/lib64" "$root/modules" \
    "$root/proc" "$root/sys" "$root/dev" "$root/tmp" "$root/opt/qwen" \
    "$root/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct"
  cp /usr/bin/busybox "$root/bin/busybox"
  for command in sh mount insmod cat basename poweroff mkdir sleep ln; do
    ln -s busybox "$root/bin/$command"
  done
  cp "$stage/rngd-qwen" "$root/usr/bin/rngd-qwen"
  copy_libraries "$stage/rngd-qwen" "$root"
  cp "$stage/bootloader.signed" "$root/opt/qwen/bootloader.signed"
  cp "$stage/firmware.bin" "$root/opt/qwen/firmware.bin"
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
set -eu
export PATH=/bin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=1G tmpfs /tmp
while read -r module; do insmod "$module"; done </modules.list
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  test -b /dev/vda && break
  sleep 1
done
test -b /dev/vda
mount -t ext4 -o ro /dev/vda /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct
NPU_PCI=
for device in /sys/bus/pci/devices/*; do
  if [ "$(cat "$device/vendor")" = 0x1ed2 ] && \
     [ "$(cat "$device/device")" = 0x0001 ]; then
    NPU_PCI=$(basename "$device")
    break
  fi
done
test -n "$NPU_PCI"
mkdir -p /tmp/qwen-model
ln -s /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/config.json \
  /tmp/qwen-model/config.json
ln -s /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/params-Qwen2.5-0.5B-Instruct-qwen2-24L-W16A16KV16-shard_size=5000000000-468ddb3c2472c3443ecb71e0f86cd692c5ac3b1ba5fed525c8585fa6004f8db1.safetensors/model.safetensors \
  /tmp/qwen-model/model.safetensors
echo "QWEN_DIRECT_PCI $NPU_PCI"
/usr/bin/rngd-qwen --check /tmp/qwen-model
export POLYTIME_NPU_PE_LOOP=1
export POLYTIME_NPU_MODEL_NATIVE=1
export POLYTIME_NPU_BATCH8=1
export POLYTIME_NPU_LINK_FP=1
export POLYTIME_NPU_CACHE_TASKS=1
export POLYTIME_NPU_MULTI_CHUNK=1
export POLYTIME_NPU_BF16_ACTIVATIONS=1
export POLYTIME_NPU_MODEL_TEMPORAL_BF16=1
export POLYTIME_NPU_FUSE_SWIGLU=1
export POLYTIME_NPU_FUSE_CONVERSION_GEMV=1
export POLYTIME_NPU_TEMPORAL_16=1
export POLYTIME_NPU_TEMPORAL_128=1
export POLYTIME_NPU_FOLD_SINGLETON_ATTENTION=1
export POLYTIME_NPU_FUSE_RESIDUAL_NORM=1
export POLYTIME_NPU_FUSE_GATE_UP=1
export POLYTIME_NPU_PARALLEL_SILU=1
export POLYTIME_NPU_TIME56=1
export POLYTIME_NPU_TIME304=1
export POLYTIME_NPU_PROFILE=1
set +e
/usr/bin/rngd-qwen "vfio:$NPU_PCI" \
  /opt/qwen/bootloader.signed /opt/qwen/firmware.bin /tmp/qwen-model \
  151644 \
  1 /tmp/qwen-direct --repeat 1
status=$?
if [ "$status" -eq 0 ]; then
  cat /tmp/qwen-direct.json
  echo
  echo QWEN_DIRECT_GRAPH_COMPLETE
else
  echo "QWEN_DIRECT_GRAPH_ERROR rc=$status"
fi
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$work/initramfs.cpio.gz")
  sha256sum "$stage"/{rngd-qwen,bootloader.signed,firmware.bin} \
    "$work/initramfs.cpio.gz" >"$work/inputs.sha256"
  printf 'QWEN_DIRECT_PREPARED initramfs=%s\n' "$work/initramfs.cpio.gz"
}

owned=0
vm_pid=
restore_card() {
  local status=$? device=/sys/bus/pci/devices/$card group
  trap - EXIT INT TERM
  set +e
  if [[ -n $vm_pid ]] && kill -0 "$vm_pid" 2>/dev/null; then
    kill -TERM "$vm_pid"
    wait "$vm_pid"
  fi
  if [[ $owned == 1 ]]; then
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
    if [[ $(readlink -f "$device/driver") == "$host_driver" ]]; then
      printf 'QWEN_DIRECT_HOST_DRIVER_RESTORED %s\n' "$card"
    else
      printf 'QWEN_DIRECT_HOST_DRIVER_RESTORE_FAILED %s\n' "$card" >&2
      status=1
    fi
  fi
  exit "$status"
}

run_remote() {
  local device=/sys/bus/pci/devices/$card group vm_status=0
  test -r "$work/initramfs.cpio.gz"
  test -r "$model_disk"
  [[ $(readlink -f "$device/driver") == "$host_driver" ]]
  group=$(basename "$(readlink -f "$device/iommu_group")")
  [[ $(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l) == 1 ]]
  exec 9>/run/lock/polytime-rngd-9d-vm.lock
  flock -n 9
  modprobe vfio-pci
  trap restore_card EXIT INT TERM
  printf 'vfio-pci' >"$device/driver_override"
  owned=1
  printf '%s' "$card" >"$host_driver/unbind"
  printf '%s' "$card" >"$vfio_driver/bind"
  [[ $(readlink -f "$device/driver") == "$vfio_driver" && -e /dev/vfio/$group ]]
  qemu-system-x86_64 \
    -machine 'q35,accel=kvm,kernel-irqchip=split' -cpu host -m 32G -smp 8 \
    -nographic -no-reboot -kernel "$kernel" -initrd "$work/initramfs.cpio.gz" \
    -drive "if=none,id=modeldisk,file=$model_disk,format=raw,readonly=on,cache=none" \
    -device virtio-blk-pci,drive=modeldisk \
    -device intel-iommu,intremap=on,caching-mode=on \
    -device pcie-root-port,id=rngd-port-0,chassis=1,slot=1,port=1,pref64-reserve=128G \
    -device "vfio-pci,host=$card,bus=rngd-port-0" \
    -append 'console=ttyS0 panic=-1 rdinit=/init intel_iommu=on' \
    >"$work/direct-graph.log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid" || vm_status=$?
  vm_pid=
  grep -q '^QWEN_DIRECT_GRAPH_COMPLETE' "$work/direct-graph.log"
  printf 'QWEN_DIRECT_GRAPH_RECORDED qemu_exit=%s\n' "$vm_status"
}

case ${1:-} in
  stage) stage_remote ;;
  prepare) prepare ;;
  run) run_remote ;;
  *) printf 'Usage: %s stage|prepare|run\n' "$0" >&2; exit 2 ;;
esac
