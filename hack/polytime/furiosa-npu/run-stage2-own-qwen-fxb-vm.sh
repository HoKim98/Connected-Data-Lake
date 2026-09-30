#!/usr/bin/env bash
set -Eeuo pipefail

# Stage-2 FXB on one owned RNGD PCI function inside Linux KVM.
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
source_work=/mnt/build/driver-latency-host68-own-v4a-cdev-qwen-vm
work=/mnt/build/polytime-stage2-own-qwen-fxb-vm
source_model=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct
artifact_model=${RNGD_ARTIFACT_MODEL:-$source_model}
model=$work/model-v3
fxb=$work/model.fxb
kernel_release=6.8.0-136-generic
kernel_image=/boot/vmlinuz-$kernel_release
module_image=${RNGD_MODULE_IMAGE:-$work/stage/furiosa_rngd.ko}
ipc_timeout_ms=${RNGD_IPC_TIMEOUT_MS:-0}
module_source=$work/stage/modules
card=${RNGD_STAGE2_CARD:-0000:e3:00.0}
host_npu_id=${RNGD_STAGE2_HOST_NPU_ID:-2}
host_port=${RNGD_STAGE2_HOST_PORT:-18127}
engine_mode=${RNGD_STAGE2_ENGINE_MODE:-fxb}
server_executable=${RNGD_SERVER_EXECUTABLE:-/mnt/build/venvs/furiosa-llm-2026.4.0b7/bin/furiosa-llm}
irqchip=${RNGD_VM_IRQCHIP:-split}
[[ $engine_mode == fxb || $engine_mode == artifact ]]
[[ $card =~ ^[[:xdigit:]]{4}:[[:xdigit:]]{2}:[[:xdigit:]]{2}\.[0-7]$ ]]
[[ $host_npu_id =~ ^[0-9]+$ && $host_port =~ ^[0-9]+$ ]]
card_slot=${card#*:}
card_slot=${card_slot%%:*}
lock=/run/lock/polytime-rngd-${card_slot}-vm.lock
host_driver=/sys/bus/pci/drivers/furiosa_rngd
vfio_driver=/sys/bus/pci/drivers/vfio-pci

stage_remote() {
  local local_fxb=${1:?Usage: stage LOCAL_FXB}
  local compiled_model=${2:-}
  [[ -s $local_fxb ]]
  ssh -o BatchMode=yes "$remote" \
    "mkdir -p '$work/stage/modules' '$work/trace' && cp -a '$source_work/stage/.' '$work/stage/' && test -f '$source_model/config.json'"
  scp -q -- "$local_fxb" "$remote:$fxb"
  scp -q -- "$0" "$remote:$work/run-stage2-own-qwen-fxb-vm.sh"
  scp -q -- "$(dirname -- "$0")/bench-official-driver-105.py" "$remote:$work/bench.py"
  scp -q -- "$(dirname -- "$0")/prepare-v3-model-alias.py" \
    "$remote:$work/prepare-v3-model-alias.py"
  if [[ -n $compiled_model ]]; then
    rsync -a --delete -- "$compiled_model/" "$remote:$model/"
    if [[ $engine_mode == artifact ]]; then artifact_model=$model; fi
  else
    ssh -o BatchMode=yes "$remote" \
      "python3 '$work/prepare-v3-model-alias.py' '$source_model' '$model' 'lm_head.weight' 'model.embed_tokens.weight'"
  fi
  ssh -o BatchMode=yes "$remote" \
    "test -s '$fxb' && sudo -n env RNGD_MODULE_IMAGE='$module_image' RNGD_IPC_TIMEOUT_MS='$ipc_timeout_ms' RNGD_STAGE2_ENGINE_MODE='$engine_mode' RNGD_ARTIFACT_MODEL='$artifact_model' RNGD_SERVER_EXECUTABLE='$server_executable' '$work/run-stage2-own-qwen-fxb-vm.sh' prepare"
  printf 'STAGE2_QWEN_STAGED remote=%s fxb=%s vm=%s card=%s port=%s\n' \
    "$remote" "$fxb" "$work" "$card" "$host_port"
}

prepare() {
  local root=$work/root module
  mkdir -p "$work/trace" "$root/bin" "$root/modules" "$root/proc" \
    "$root/sys" "$root/dev" "$root/tmp" "$root/run" "$root/hostroot" \
    "$root/trace" "$root/lib/firmware"
  cp /usr/bin/busybox "$root/bin/busybox"
  for command in sh mount insmod mkdir cat grep ip chroot poweroff sleep; do
    ln -sfn busybox "$root/bin/$command"
  done
  : >"$root/modules.list"
  for module in netfs 9pnet 9pnet_virtio 9p; do
    cp "$module_source/$module.ko" "$root/modules/$module.ko"
    printf '/modules/%s.ko\n' "$module" >>"$root/modules.list"
  done
  cp "$module_image" "$root/modules/furiosa_rngd.ko"
  printf '%s\n' "$ipc_timeout_ms" >"$root/ipc-timeout-ms"
  printf '%s\n' "$engine_mode" >"$root/engine-mode"
  printf '%s\n' "$server_executable" >"$root/server-executable"
  if [[ $engine_mode == artifact ]]; then
    printf '%s\n' "$artifact_model" >"$root/serve-model"
  else
    printf '%s\n' "$model" >"$root/serve-model"
  fi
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
ipc_timeout_ms=$(cat /ipc-timeout-ms)
set --
if [ "$ipc_timeout_ms" -gt 0 ]; then
  set -- "ipc_timeout_ms=$ipc_timeout_ms"
fi
insmod /modules/furiosa_rngd.ko "$@"
test -c /dev/rngd/npu0mgmt
echo CUSTOM_QWEN_DRIVER_READY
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
mount --bind /trace /hostroot/mnt/build/polytime-stage2-own-qwen-fxb-vm/trace
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
engine_mode=$(cat /engine-mode)
serve_model=$(cat /serve-model)
server_executable=$(cat /server-executable)
set --
if [ "$engine_mode" = fxb ]; then
  set -- --fxb /mnt/build/polytime-stage2-own-qwen-fxb-vm/model.fxb
fi
chroot /hostroot /usr/bin/env \
    HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache HF_HOME=/tmp/hf \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RUST_LOG=span=info TUC_PROFILE_LEVEL=info \
    FURIOSA_TELEMETRY_TARGET=telemetry_core,telemetry_sprinter \
    FURIOSA_PROFILER_OUTPUT_PATH=/mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/canonical-profile.json \
    "$server_executable" serve \
    "$serve_model" "$@" \
    --served-model-name furiosa-ai/Qwen2.5-0.5B-Instruct \
    --host 0.0.0.0 --port 8000 \
    -tp 1 -pp 1 -dp 1 --devices npu:0 \
    --no-enable-jit-compilation &
server_pid=$!
ready=0
for i in $(/bin/busybox seq 1 120); do
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo CUSTOM_QWEN_SERVER_EARLY_EXIT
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
  echo CUSTOM_QWEN_HTTP_READY
  chroot /hostroot /usr/bin/python3 \
    /mnt/build/polytime-stage2-own-qwen-fxb-vm/bench.py record-vm-identity \
    --output /mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/vm-identity.json
  while [ ! -e /trace/stop ]; do
    if ! kill -0 "$server_pid" 2>/dev/null; then
      echo CUSTOM_QWEN_SERVER_UNEXPECTED_EXIT
      break
    fi
    sleep 5
  done
fi
kill -TERM "$server_pid" 2>/dev/null || true
sleep 5
kill -KILL "$server_pid" 2>/dev/null || true
echo CUSTOM_QWEN_SERVER_STOPPED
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
      printf 'CUSTOM_QWEN_HOST_VFIO_BUSY %s\n' "$card" >&2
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
      printf 'CUSTOM_QWEN_HOST_DRIVER_RESTORED %s\n' "$card"
    else
      status=1
    fi
  fi
  exit "$status"
}

serve() {
  local device=/sys/bus/pci/devices/$card group
  [[ -f $kernel_image && -f $work/initramfs.cpio.gz ]]
  [[ -f $model/config.json && -s $fxb ]]
  [[ -x $server_executable ]]
  [[ $(sha256sum "$module_image" | cut -d ' ' -f 1) == \
     $(sha256sum "$work/root/modules/furiosa_rngd.ko" | cut -d ' ' -f 1) ]]
  [[ $(readlink -f "$device/driver") == "$host_driver" ]]
  [[ $(<"$device/driver_override") == '(null)' ]]
  group=$(basename "$(readlink -f "$device/iommu_group")")
  [[ $(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l) == 1 ]]
  if fuser /dev/rngd/npu"$host_npu_id"* >/dev/null 2>&1; then
    printf 'CUSTOM_QWEN_HOST_CARD_OWNED\n' >&2
    return 1
  fi
  exec 9>"$lock"
  flock -n 9
  modprobe vfio-pci
  rm -f "$work/trace/stop"
  rm -f "$work/trace/vm-identity.json"
  trap restore EXIT INT TERM
  printf 'vfio-pci' >"$device/driver_override"
  bound=1
  printf '%s' "$card" >"$host_driver/unbind"
  printf '%s' "$card" >"$vfio_driver/bind"
  [[ $(readlink -f "$device/driver") == "$vfio_driver" && -e /dev/vfio/$group ]]
  printf 'CUSTOM_QWEN_QEMU log=%s\n' "$work/serve.log"
  qemu-system-x86_64 \
    -machine "q35,accel=kvm,kernel-irqchip=$irqchip" -cpu host -m 16G -smp 16 \
    -nographic -no-reboot -kernel "$kernel_image" -initrd "$work/initramfs.cpio.gz" \
    -append 'console=ttyS0 panic=-1 rdinit=/init' \
    -virtfs 'local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot' \
    -virtfs "local,path=$work/trace,mount_tag=trace,security_model=none,id=trace" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$host_port-:8000" \
    -device 'virtio-net-pci,netdev=net0' \
    -device 'pcie-root-port,id=rngd-port-0,chassis=1,slot=1,port=1,pref64-reserve=128G' \
    -device "vfio-pci,host=$card,bus=rngd-port-0" \
    >"$work/serve.log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid"
  vm_pid=
  grep -q '^CUSTOM_QWEN_HTTP_READY' "$work/serve.log"
  grep -q '^CUSTOM_QWEN_SERVER_STOPPED' "$work/serve.log"
  if grep -q '^CUSTOM_QWEN_SERVER_UNEXPECTED_EXIT' "$work/serve.log"; then
    return 1
  fi
}

case ${1:-} in
  stage) stage_remote "${2:?Usage: stage LOCAL_FXB}" "${3:-}" ;;
  launch)
    stage_remote "${2:?Usage: launch LOCAL_FXB}" "${3:-}"
    ssh -o BatchMode=yes "$remote" \
      "sudo -n env RNGD_STAGE2_CARD='$card' RNGD_STAGE2_HOST_NPU_ID='$host_npu_id' RNGD_STAGE2_HOST_PORT='$host_port' RNGD_MODULE_IMAGE='$module_image' RNGD_IPC_TIMEOUT_MS='$ipc_timeout_ms' RNGD_STAGE2_ENGINE_MODE='$engine_mode' RNGD_SERVER_EXECUTABLE='$server_executable' RNGD_VM_IRQCHIP='$irqchip' '$work/run-stage2-own-qwen-fxb-vm.sh' serve"
    ;;
  prepare) [[ $(id -u) == 0 ]]; [[ -s $fxb ]]; prepare ;;
  serve) [[ $(id -u) == 0 ]]; serve ;;
  *) printf 'Usage: %s stage|launch LOCAL_FXB [COMPILED_MODEL] | prepare | serve\n' "$0" >&2; exit 2 ;;
esac
