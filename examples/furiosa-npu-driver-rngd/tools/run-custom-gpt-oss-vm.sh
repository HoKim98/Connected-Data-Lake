#!/usr/bin/env bash
set -Eeuo pipefail

# Serve FuriosaAI's prebuilt TP32 bundle on the independently built RNGD
# driver. This wrapper runs only on the isolated four-card VFIO/KVM host.
work=/mnt/build/custom-gpt-oss-vm
kernel=$work/vmlinuz-7.0.0-30-generic
initramfs=$work/initramfs.cpio.gz
cards=(0000:9d:00.0 0000:9e:00.0 0000:e3:00.0 0000:e4:00.0)
host_driver=/sys/bus/pci/drivers/furiosa_rngd
vfio_driver=/sys/bus/pci/drivers/vfio-pci
model_disk=${RNGD_MODEL_DISK:-}
module_image=${RNGD_MODULE_IMAGE:-$work/stage/furiosa_rngd.ko}
trace_serve=${RNGD_SERVE_TRACE:-0}
serve_cpus=${RNGD_SERVE_CPUS:-64}

serving_mode() {
  [[ $1 == serve || $1 == serve-latest ]]
}

card_mode() {
  [[ $1 == driver || $1 == bandwidth || $1 == recover ]] || serving_mode "$1"
}

if [[ $(id -u) != 0 ]]; then
  printf 'Run this VM controller with sudo.\n' >&2
  exit 1
fi

prepare() {
  local root=$work/root module
  mkdir -p "$work" "$root/bin" "$root/modules" "$root/proc" \
    "$root/sys" "$root/dev" "$root/tmp" "$root/run" "$root/hostroot" \
    "$root/trace" "$work/trace"
  cp /usr/bin/busybox "$root/bin/busybox"
  for command in sh mount insmod mkdir cat grep ip chroot poweroff sleep; do
    ln -sfn busybox "$root/bin/$command"
  done
  : >"$root/modules.list"
  for module in netfs 9pnet 9pnet_virtio 9p; do
    cp "$work/stage/modules/$module.ko" "$root/modules/$module.ko"
    printf '/modules/%s.ko\n' "$module" >>"$root/modules.list"
  done
  cp "$module_image" "$root/modules/furiosa_rngd.ko"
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
mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 \
  hostroot /hostroot
mount -t 9p -o trans=virtio,version=9p2000.L,cache=mmap,msize=262144 \
  trace /trace
if grep -q official_model_disk=1 /proc/cmdline; then
  for i in $(/bin/busybox seq 1 50); do
    test -b /dev/vda && break
    sleep 1
  done
  test -b /dev/vda
  mount -t ext4 -o ro /dev/vda /hostroot/mnt/build/models/furiosa-ai/gpt-oss-120b
  echo OFFICIAL_VM_MODEL_DISK_READY
fi
/bin/busybox hostname "$(/bin/busybox cat /hostroot/etc/hostname)"
mount -t tmpfs -o size=16G tmpfs /tmp
mount -t tmpfs -o size=2G tmpfs /run
mkdir -p /tmp/home /tmp/cache /tmp/hf /dev/shm
mkdir -p /tmp/tiktoken-rs-cache
/bin/busybox cp \
  /hostroot/mnt/build/tiktoken-rs-cache/fb374d419588a4632f3f557e76b4b70aebbca790 \
  /tmp/tiktoken-rs-cache/fb374d419588a4632f3f557e76b4b70aebbca790
mount -t tmpfs -o size=8G tmpfs /dev/shm
mount --bind /proc /hostroot/proc
mount --bind /sys /hostroot/sys
mount --bind /dev /hostroot/dev
mount --bind /tmp /hostroot/tmp
mount --bind /run /hostroot/run
mount --bind /trace /hostroot/mnt/build/custom-gpt-oss-vm/trace
echo OFFICIAL_VM_CHROOT_READY
if grep -q official_smoke=1 /proc/cmdline; then
  echo trace-share-ready >/trace/smoke-proof
  chroot /hostroot /bin/bash -lc \
    'test "$(cat /mnt/build/custom-gpt-oss-vm/trace/smoke-proof)" = trace-share-ready && echo OFFICIAL_VM_TRACE_SHARE_READY'
  chroot /hostroot /bin/bash -lc \
    'test "$(uname -r)" = 7.0.0-30-generic && test -f /mnt/build/prepare-official-gpt-oss-120b.sh && echo OFFICIAL_VM_SMOKE_PASSED'
  chroot /hostroot /usr/bin/env TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache \
    /mnt/build/venvs/furiosa-llm-2026.3.0/bin/python -c \
    'from openai_harmony import HarmonyEncodingName, load_harmony_encoding; load_harmony_encoding(HarmonyEncodingName.HARMONY_GPT_OSS); print("OFFICIAL_VM_HARMONY_CACHE_READY")'
  poweroff -f
fi
ip link set lo up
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
chroot /hostroot /usr/sbin/sshd -t -f /tmp/sshd_config
chroot /hostroot /usr/sbin/sshd -D -e -f /tmp/sshd_config &
echo OFFICIAL_VM_SSH_READY
if grep -q official_ssh_smoke=1 /proc/cmdline; then
  sleep 120
  poweroff -f
fi
if grep -q official_recover=1 /proc/cmdline; then
  chroot /hostroot /sbin/modprobe vfio-pci
  for pci in 0000:01:00.0 0000:02:00.0 0000:03:00.0 0000:04:00.0; do
    echo "RNGD_PE_RECOVERY_BEGIN pci=$pci"
    chroot /hostroot /mnt/build/rngd-retire-pe-groups "$pci"
  done
  echo OFFICIAL_VM_PE_RECOVERY_COMPLETE
  poweroff -f
fi
insmod /modules/furiosa_rngd.ko
test "$(uname -r)" = 7.0.0-30-generic
for n in 0 1 2 3; do
  test -c "/dev/rngd/npu${n}mgmt"
  test -c "/dev/rngd/npu${n}pe0-3"
  test -c "/dev/rngd/npu${n}pe4-7"
done
echo CUSTOM_DRIVER_FOUR_CARDS_BOUND
info=$(chroot /hostroot /usr/bin/furiosa-smi info)
printf '%s\n' "$info"
for n in 0 1 2 3; do
  printf '%s\n' "$info" | grep -q "| rngd | npu$n "
done
echo OFFICIAL_VM_DRIVER_READY
if grep -q official_bandwidth_before_serve=1 /proc/cmdline; then
  chroot /hostroot /mnt/build/custom-gpt-oss-vm/stage/rngd-vm-bandwidth
  echo CUSTOM_DRIVER_BANDWIDTH_BEFORE_SERVE=1
fi
if grep -q official_bandwidth=1 /proc/cmdline; then
  if chroot /hostroot /mnt/build/custom-gpt-oss-vm/stage/rngd-vm-bandwidth; then
    echo CUSTOM_DRIVER_BANDWIDTH_READY
  else
    echo CUSTOM_DRIVER_BANDWIDTH_FAILED
  fi
  poweroff -f
fi
if grep -q official_driver_smoke=1 /proc/cmdline; then
  poweroff -f
fi
if grep -q official_latest=1 /proc/cmdline; then
  release=latest
else
  release=stable
fi
trace_prefix=/mnt/build/custom-gpt-oss-vm/trace/custom-serve-$(/bin/busybox date -u +%Y%m%dT%H%M%SZ).trace
if grep -q official_serve_trace=1 /proc/cmdline; then
  chroot /hostroot /usr/bin/env \
      HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache HF_HOME=/tmp/hf \
      TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache \
      HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1 \
      PYTHONUNBUFFERED=1 \
      BIND_HOST=0.0.0.0 OFFICIAL_RELEASE="$release" \
      /usr/bin/strace -ff -tt -yy -s 128 \
        -e trace=openat,ioctl,mmap,io_uring_setup,io_uring_enter \
        -o "$trace_prefix" \
      /bin/bash /mnt/build/prepare-official-gpt-oss-120b.sh serve &
else
  chroot /hostroot /usr/bin/env \
      HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache HF_HOME=/tmp/hf \
      TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache \
      HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1 \
      PYTHONUNBUFFERED=1 \
      BIND_HOST=0.0.0.0 OFFICIAL_RELEASE="$release" \
      /bin/bash /mnt/build/prepare-official-gpt-oss-120b.sh serve &
fi
server_pid=$!
ready=0
for i in $(/bin/busybox seq 1 720); do
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo CUSTOM_DRIVER_SERVER_EARLY_EXIT
    chroot /hostroot /usr/bin/furiosa-smi ps || true
    for trace in /trace/custom-serve-*.trace.*; do
      test -f "$trace" || continue
      if grep -Eq '/dev/rngd|p2pmem|new_pe_ids|= -1 (EINVAL|EIO|ENOTTY|EOPNOTSUPP)' "$trace"; then
        echo "CUSTOM_DRIVER_TRACE $trace"
        grep -E '/dev/rngd|p2pmem|new_pe_ids|= -1 (EINVAL|EIO|ENOTTY|EOPNOTSUPP)' "$trace" | /bin/busybox tail -40
      fi
    done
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
  echo CUSTOM_DRIVER_SERVER_READY
  if chroot /hostroot /usr/bin/timeout 30 /usr/bin/furiosa-smi ps; then
    echo CUSTOM_DRIVER_SMI_PS_OK
  else
    echo CUSTOM_DRIVER_SMI_PS_FAILED
  fi
  for trial in 1 2 3; do
    if chroot /hostroot /usr/bin/curl --noproxy '*' --silent --show-error --fail \
        --max-time 600 -H 'Content-Type: application/json' \
        --data-binary @/mnt/build/custom-gpt-oss-vm/request.json \
        http://127.0.0.1:8000/v1/chat/completions \
        --write-out "CUSTOM_DRIVER_CURL trial=$trial http=%{http_code} total_s=%{time_total} first_byte_s=%{time_starttransfer}\n" \
        --output "/tmp/custom-response-$trial.sse"; then
      /bin/busybox cp "/tmp/custom-response-$trial.sse" \
        "/trace/custom-response-$trial.sse"
      token_events=$(chroot /hostroot /usr/bin/python3 - "/tmp/custom-response-$trial.sse" <<'COUNT_SSE_TOKENS'
import json
import sys

count = 0
with open(sys.argv[1], encoding="utf-8") as response:
    for line in response:
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if payload == "[DONE]":
            continue
        event = json.loads(payload)
        for choice in event.get("choices") or []:
            ids = choice.get("token_ids") or []
            delta = choice.get("delta") or {}
            if ids:
                count += len(ids)
            elif any(delta.get(key) for key in ("content", "reasoning")):
                count += 1
print(count)
COUNT_SSE_TOKENS
      )
      if [ "$token_events" -gt 0 ]; then
        echo "CUSTOM_DRIVER_HTTP_POST_OK trial=$trial token_events=$token_events"
        /bin/busybox head -c 512 "/tmp/custom-response-$trial.sse"
        echo
      else
        echo "CUSTOM_DRIVER_HTTP_ZERO_TOKENS trial=$trial"
        /bin/busybox head -c 512 "/tmp/custom-response-$trial.sse"
        echo
        break
      fi
    else
      echo "CUSTOM_DRIVER_HTTP_POST_FAILED trial=$trial"
      break
    fi
  done
else
  echo CUSTOM_DRIVER_SERVER_NOT_READY
fi
kill -TERM "$server_pid" 2>/dev/null || true
sleep 10
kill -KILL "$server_pid" 2>/dev/null || true
echo CUSTOM_DRIVER_SERVER_STOPPED
poweroff -f
GUEST_INIT
  chmod +x "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  printf 'Prepared %s with %s and the four 9p modules.\n' "$initramfs" "$kernel"
}

check_cards() {
  local mode=$1 card group device
  [[ -d $work/trace && ! -L $work/trace ]]
  (cd "$work" && sha256sum -c SHA256SUMS)
  [[ -f $module_image && -f $work/root/modules/furiosa_rngd.ko ]]
  [[ $(sha256sum "$module_image" | cut -d ' ' -f 1) == \
     $(sha256sum "$work/root/modules/furiosa_rngd.ko" | cut -d ' ' -f 1) ]]
  [[ $(modinfo -F vermagic "$work/stage/furiosa_rngd.ko") == 7.0.0-30-generic* ]]
  [[ -f $initramfs ]] || prepare
  for card in "${cards[@]}"; do
    device=/sys/bus/pci/devices/$card
    [[ $(<"$device/vendor") == 0x1ed2 ]]
    [[ $(<"$device/device") == 0x0001 ]]
    [[ $(readlink -f "$device/driver") == "$host_driver" ]]
    [[ $(<"$device/driver_override") == '(null)' ]]
    group=$(basename "$(readlink -f "$device/iommu_group")")
    [[ $(find "/sys/kernel/iommu_groups/$group/devices" -mindepth 1 -maxdepth 1 -type l | wc -l) == 1 ]]
  done
  if [[ $mode == recover ]]; then
    [[ -x /mnt/build/rngd-retire-pe-groups ]]
  fi
  if [[ $mode == bandwidth ]]; then
    [[ -x $work/stage/rngd-vm-bandwidth ]]
  fi
  if serving_mode "$mode"; then
    [[ -f /mnt/build/models/furiosa-ai/gpt-oss-120b/model.safetensors.index.json ]]
    [[ -x $work/stage/rngd-vm-bandwidth ]]
    if [[ -n $model_disk ]]; then
      [[ -f $model_disk && ! -L $model_disk ]]
      [[ $(stat -c %s "$model_disk") -ge 70000000000 ]]
    fi
    if [[ $mode == serve-latest ]]; then
      [[ -f /mnt/build/venvs/furiosa-llm-2026.4.0b7/bin/furiosa-llm ]]
      [[ -f /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb ]]
      if ! /mnt/build/venvs/furiosa-llm-2026.4.0b7/bin/fxb show \
          /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb \
          >"$work/latest-fxb-preflight.log" 2>&1; then
        printf 'The staged 2026.4.0b7 SDK cannot parse the September FXB manifest.\n' >&2
        cat "$work/latest-fxb-preflight.log" >&2
        exit 1
      fi
    else
      [[ -f /mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm ]]
      [[ -f /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb ]]
    fi
  fi
  if fuser /dev/rngd/* >/dev/null 2>&1; then
    printf 'A host process owns an RNGD node.\n' >&2
    exit 1
  fi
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
    if [[ -d $device ]]; then
      group=$(basename "$(readlink -f "$device/iommu_group")")
      for _ in {1..50}; do
        [[ ! -e /dev/vfio/$group ]] || ! fuser "/dev/vfio/$group" >/dev/null 2>&1 && break
        sleep 0.1
      done
      if [[ -e /dev/vfio/$group ]] && fuser "/dev/vfio/$group" >/dev/null 2>&1; then
        printf 'HOST_VFIO_GROUP_BUSY %s %s\n' "$card" "$group" >&2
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
        printf 'HOST_DRIVER_RESTORED %s\n' "$card"
      else
        printf 'HOST_DRIVER_RESTORE_FAILED %s\n' "$card" >&2
        status=1
      fi
    fi
  done
  exit "$status"
}

run_vm() {
  local mode=$1 card index fd group device
  if serving_mode "$mode"; then
    [[ $serve_cpus =~ ^[0-9]+$ ]]
    (( serve_cpus >= 16 && serve_cpus <= $(nproc) ))
  fi
  if card_mode "$mode"; then
    check_cards "$mode"
    if serving_mode "$mode"; then
      printf '%s  %s\n' \
        446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d \
        /mnt/build/tiktoken-rs-cache/fb374d419588a4632f3f557e76b4b70aebbca790 | sha256sum -c -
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
      [[ $(readlink -f "$device/driver") == "$vfio_driver" ]]
      [[ -e /dev/vfio/$group ]]
    done
  else
    [[ -f $initramfs ]] || prepare
  fi
  local -a args=(
    -machine 'q35,accel=kvm,kernel-irqchip=split' -cpu host
    -m "$(case $mode in serve|serve-latest) echo 104G ;; driver|bandwidth) echo 16G ;; recover|smoke|ssh-smoke) echo 2048 ;; esac)"
    -smp "$(serving_mode "$mode" && echo "$serve_cpus" || echo 2)"
    -nographic -no-reboot -kernel "$kernel" -initrd "$initramfs"
    -append "console=ttyS0 panic=-1 rdinit=/init $([[ $mode == smoke ]] && echo official_smoke=1) $([[ $mode == ssh-smoke ]] && echo official_ssh_smoke=1) $([[ $mode == driver ]] && echo official_driver_smoke=1) $([[ $mode == bandwidth ]] && echo official_bandwidth=1) $([[ $mode == recover ]] && echo 'official_recover=1 intel_iommu=on') $([[ $mode == serve-latest ]] && echo official_latest=1) $(serving_mode "$mode" && echo official_bandwidth_before_serve=1) $([[ -n $model_disk ]] && echo official_model_disk=1) $([[ $trace_serve == 1 ]] && echo official_serve_trace=1)"
    -virtfs 'local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot'
    -virtfs "local,path=$work/trace,mount_tag=trace,security_model=none,id=trace"
    -netdev 'user,id=net0,hostfwd=tcp:127.0.0.1:18000-:8000,hostfwd=tcp:127.0.0.1:2222-:22'
    -device 'virtio-net-pci,netdev=net0'
  )
  if [[ $mode == recover ]]; then
    args+=(-device 'intel-iommu,intremap=on,caching-mode=on')
  fi
  if [[ -n $model_disk ]]; then
    args+=(-drive "if=none,id=modeldisk,file=$model_disk,format=raw,readonly=on,cache=none")
    args+=(-device 'virtio-blk-pci,drive=modeldisk')
  fi
  if card_mode "$mode"; then
    for index in "${!cards[@]}"; do
      args+=(-device "pcie-root-port,id=rngd-port-$index,chassis=$((index + 1)),slot=$((index + 1)),port=$((index + 1)),pref64-reserve=128G")
      args+=(-device "vfio-pci,host=${cards[$index]},bus=rngd-port-$index")
    done
  fi
  printf 'QEMU mode=%s log=%s\n' "$mode" "$work/$mode.log"
  qemu-system-x86_64 "${args[@]}" >"$work/$mode.log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid"
  vm_pid=
  if [[ $mode == smoke ]] && ! grep -q '^OFFICIAL_VM_SMOKE_PASSED' "$work/$mode.log"; then
    printf 'The VM did not complete the root filesystem smoke.\n' >&2
    return 1
  fi
  if [[ $mode == smoke ]] && ! grep -q '^OFFICIAL_VM_HARMONY_CACHE_READY' "$work/$mode.log"; then
    printf 'The VM did not load the Harmony vocabulary from writable guest cache.\n' >&2
    return 1
  fi
  if [[ $mode == smoke ]] && ! grep -q '^OFFICIAL_VM_TRACE_SHARE_READY' "$work/$mode.log"; then
    printf 'The VM did not verify the writable trace share.\n' >&2
    return 1
  fi
  if [[ $mode == ssh-smoke ]] && ! grep -q '^OFFICIAL_VM_SSH_READY' "$work/$mode.log"; then
    printf 'The VM did not start the SSH command bridge.\n' >&2
    return 1
  fi
  if [[ $mode == driver ]] && ! grep -q '^OFFICIAL_VM_DRIVER_READY' "$work/$mode.log"; then
    printf 'The four-card VM did not complete driver initialization.\n' >&2
    return 1
  fi
  if [[ $mode == bandwidth ]] && \
     { ! grep -q '^PDMA_BANDWIDTH_EXACT=1' "$work/$mode.log" || \
       ! grep -q '^PDMA_BANDWIDTH_RESTORED=1' "$work/$mode.log" || \
       ! grep -q '^PDMA_URING_BANDWIDTH channels=4 rounds=8 completed_bytes=1073741824 ' "$work/$mode.log" || \
       ! grep -q '^PDMA_URING_EXACT=1' "$work/$mode.log" || \
       ! grep -q '^PDMA_URING_RESTORED=1' "$work/$mode.log" || \
       ! grep -q '^CUSTOM_DRIVER_BANDWIDTH_READY' "$work/$mode.log"; }; then
    printf 'The VM did not complete exact PDMA bandwidth and restoration checks.\n' >&2
    return 1
  fi
  if [[ $mode == recover ]] && ! grep -q '^OFFICIAL_VM_PE_RECOVERY_COMPLETE' "$work/$mode.log"; then
    printf 'The four-card VM did not retire both PE groups on every card.\n' >&2
    return 1
  fi
  if serving_mode "$mode"; then
    if { [[ -z $model_disk ]] || grep -q '^OFFICIAL_VM_MODEL_DISK_READY' "$work/$mode.log"; } && \
       grep -q '^CUSTOM_DRIVER_BANDWIDTH_BEFORE_SERVE=1' "$work/$mode.log" && \
       grep -q '^CUSTOM_DRIVER_SMI_PS_OK' "$work/$mode.log" && \
       [[ $(grep -c '^CUSTOM_DRIVER_HTTP_POST_OK trial=' "$work/$mode.log") == 3 ]] && \
       grep -q '^CUSTOM_DRIVER_SERVER_STOPPED' "$work/$mode.log"; then
      return 0
    fi
    printf 'The custom-driver model server did not complete an HTTP POST.\n' >&2
    return 1
  fi
}

case ${1:-} in
  prepare) prepare ;;
  smoke) run_vm smoke ;;
  ssh-smoke) run_vm ssh-smoke ;;
  driver) run_vm driver ;;
  recover) run_vm recover ;;
  serve) run_vm serve ;;
  serve-latest) run_vm serve-latest ;;
  bandwidth) run_vm bandwidth ;;
  *) printf 'Usage: %s {prepare|smoke|ssh-smoke|driver|bandwidth|recover|serve|serve-latest}\n' "$0" >&2; exit 2 ;;
esac
