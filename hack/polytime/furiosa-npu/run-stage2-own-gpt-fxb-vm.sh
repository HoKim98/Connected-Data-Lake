#!/usr/bin/env bash
set -Eeuo pipefail

# Stage-2 FXB on four owned RNGD PCI functions inside Linux KVM.
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
source_work=/mnt/build/driver-latency-v4-gpt-vm
work=/mnt/build/polytime-stage2-own-gpt-fxb-vm
model=/mnt/build/models/furiosa-ai/gpt-oss-120b
fxb=$work/model.fxb
kernel_release=${RNGD_KERNEL_RELEASE:-7.0.0-30-generic}
kernel=${RNGD_KERNEL_IMAGE:-$work/vmlinuz-$kernel_release}
initramfs=$work/initramfs.cpio.gz
model_disk=${RNGD_MODEL_DISK-/mnt/build/custom-gpt-oss-vm/model.ext4}
module_image=${RNGD_MODULE_IMAGE:-$work/stage/furiosa_rngd.ko}
module_source=${RNGD_MODULE_SOURCE:-$work/stage/modules}
server_executable=${RNGD_SERVER_EXECUTABLE:-/mnt/build/venvs/furiosa-llm-2026.4.0b7/bin/furiosa-llm}
irqchip=${RNGD_VM_IRQCHIP:-split}
bandwidth_before_serve=${RNGD_BANDWIDTH_BEFORE_SERVE:-0}
trace_serve=${RNGD_SERVE_TRACE:-0}
serve_cpus=${RNGD_SERVE_CPUS:-64}
printf -v remote_options '%q ' \
  "RNGD_MODEL_DISK=$model_disk" "RNGD_KERNEL_RELEASE=$kernel_release" \
  "RNGD_KERNEL_IMAGE=$kernel" "RNGD_MODULE_IMAGE=$module_image" \
  "RNGD_MODULE_SOURCE=$module_source" "RNGD_SERVER_EXECUTABLE=$server_executable" \
  "RNGD_VM_IRQCHIP=$irqchip" "RNGD_BANDWIDTH_BEFORE_SERVE=$bandwidth_before_serve" \
  "RNGD_SERVE_CPUS=$serve_cpus" "RNGD_SERVE_TRACE=$trace_serve"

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

serving_mode() {
  [[ $1 == serve || $1 == serve-latest ]]
}

card_mode() {
  [[ $1 == driver || $1 == bandwidth || $1 == recover || $1 == runtime ]] || serving_mode "$1"
}

full_model_mode() {
  [[ $1 == runtime ]] || serving_mode "$1"
}

stage_remote() {
  local local_fxb=${1:?Usage: stage LOCAL_FXB}
  local remote_model_disk remote_kernel remote_kernel_source
  printf -v remote_model_disk '%q' "$model_disk"
  printf -v remote_kernel '%q' "$kernel"
  printf -v remote_kernel_source '%q' "$source_work/vmlinuz-$kernel_release"
  [[ -s $local_fxb ]]
  ssh -o BatchMode=yes "$remote" \
    "{ test -z $remote_model_disk || test -s $remote_model_disk; } && mkdir -p '$work/stage/modules' '$work/trace' && cp -a '$source_work/stage/.' '$work/stage/' && { test -f $remote_kernel || cp $remote_kernel_source $remote_kernel; } && test -f '$model/config.json'"
  scp -q -- "$local_fxb" "$remote:$fxb"
  scp -q -- "$0" "$remote:$work/run-stage2-own-gpt-fxb-vm.sh"
  scp -q -- "$(dirname -- "$0")/bench-official-driver-105.py" "$remote:$work/bench.py"
  ssh -o BatchMode=yes "$remote" \
    "test -s '$fxb' && sudo -n env $remote_options '$work/run-stage2-own-gpt-fxb-vm.sh' prepare"
  printf 'STAGE2_GPT_STAGED remote=%s fxb=%s vm=%s port=18126\n' "$remote" "$fxb" "$work"
}

prepare() {
  local root=$work/root module
  mkdir -p "$work" "$root/bin" "$root/modules" "$root/proc" \
    "$root/sys" "$root/dev" "$root/tmp" "$root/run" "$root/hostroot" \
    "$root/trace" "$root/lib/firmware" "$work/trace"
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
  printf '%s\n' "$kernel_release" >"$root/kernel-release"
  printf '%s\n' "$server_executable" >"$root/server-executable"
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
mount --bind /trace /hostroot/mnt/build/polytime-stage2-own-gpt-fxb-vm/trace
echo OFFICIAL_VM_CHROOT_READY
if grep -q official_smoke=1 /proc/cmdline; then
  echo trace-share-ready >/trace/smoke-proof
  chroot /hostroot /bin/bash -lc \
    'test "$(cat /mnt/build/polytime-stage2-own-gpt-fxb-vm/trace/smoke-proof)" = trace-share-ready && echo OFFICIAL_VM_TRACE_SHARE_READY'
  test "$(uname -r)" = "$(cat /kernel-release)"
  chroot /hostroot /bin/bash -lc \
    'test -f /mnt/build/prepare-official-gpt-oss-120b.sh && echo OFFICIAL_VM_SMOKE_PASSED'
  chroot /hostroot /usr/bin/env TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache \
    /mnt/build/venvs/furiosa-llm-2026.4.0b7/bin/python -c \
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
  for device in /sys/bus/pci/devices/*; do
    [ "$(cat "$device/vendor")" = 0x1ed2 ] && [ "$(cat "$device/device")" = 0x0001 ] || continue
    pci=${device##*/}
    echo "RNGD_PE_RECOVERY_BEGIN pci=$pci"
    chroot /hostroot /mnt/build/rngd-retire-pe-groups "$pci"
  done
  echo OFFICIAL_VM_PE_RECOVERY_COMPLETE
  poweroff -f
fi
mount --bind /hostroot/lib/firmware /lib/firmware
insmod /modules/furiosa_rngd.ko
test "$(uname -r)" = "$(cat /kernel-release)"
for n in 0 1 2 3; do
  test -c "/dev/rngd/npu${n}mgmt"
  test -c "/dev/rngd/npu${n}pe0-3"
  test -c "/dev/rngd/npu${n}pe4-7"
done
echo CUSTOM_DRIVER_FOUR_CARDS_BOUND
echo OFFICIAL_VM_DRIVER_READY
if grep -q polytime_runtime=1 /proc/cmdline; then
  echo POLYTIME_RUNTIME_READY
  until [ -e /trace/runtime-stop ]; do
    sleep 5
  done
  poweroff -f
fi
if grep -q official_bandwidth_before_serve=1 /proc/cmdline; then
  chroot /hostroot /mnt/build/polytime-stage2-own-gpt-fxb-vm/stage/rngd-vm-bandwidth
  echo CUSTOM_DRIVER_BANDWIDTH_BEFORE_SERVE=1
fi
if grep -q official_bandwidth=1 /proc/cmdline; then
  if chroot /hostroot /mnt/build/polytime-stage2-own-gpt-fxb-vm/stage/rngd-vm-bandwidth; then
    echo CUSTOM_DRIVER_BANDWIDTH_READY
  else
    echo CUSTOM_DRIVER_BANDWIDTH_FAILED
  fi
  poweroff -f
fi
if grep -q official_driver_smoke=1 /proc/cmdline; then
  poweroff -f
fi
server_executable=$(cat /server-executable)
chroot /hostroot /usr/bin/env \
    HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache HF_HOME=/tmp/hf \
    TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    "$server_executable" serve \
    /mnt/build/models/furiosa-ai/gpt-oss-120b \
    --fxb /mnt/build/polytime-stage2-own-gpt-fxb-vm/model.fxb \
    --served-model-name furiosa-ai/gpt-oss-120b \
    --host 0.0.0.0 --port 8000 --no-enable-jit-compilation &
server_pid=$!
ready=0
for i in $(/bin/busybox seq 1 720); do
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo CUSTOM_DRIVER_SERVER_EARLY_EXIT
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
  echo CUSTOM_DRIVER_TOKEN_ENDPOINT_READY
  chroot /hostroot /usr/bin/python3 \
    /mnt/build/polytime-stage2-own-gpt-fxb-vm/bench.py record-vm-identity \
    --output /mnt/build/polytime-stage2-own-gpt-fxb-vm/trace/vm-identity.json
  while [ ! -e /trace/token-stop ]; do
    sleep 5
  done
  echo CUSTOM_DRIVER_TOKEN_STOP_REQUESTED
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
  local mode=$1
  [[ -d $work/trace && ! -L $work/trace ]]
  [[ -f $module_image && -f $work/root/modules/furiosa_rngd.ko ]]
  [[ $(sha256sum "$module_image" | cut -d ' ' -f 1) == \
     $(sha256sum "$work/root/modules/furiosa_rngd.ko" | cut -d ' ' -f 1) ]]
  [[ $(modinfo -F vermagic "$module_image") == "$kernel_release "* ]]
  [[ -f $initramfs ]] || prepare
  if [[ $mode == recover ]]; then
    [[ -x /mnt/build/rngd-retire-pe-groups ]]
  fi
  if [[ $mode == bandwidth ]]; then
    [[ -x $work/stage/rngd-vm-bandwidth ]]
  fi
  if serving_mode "$mode"; then
    [[ -f $model/config.json && -s $fxb ]]
    [[ -x $server_executable ]]
    if [[ -n $model_disk ]]; then
      [[ -f $model_disk && ! -L $model_disk ]]
    fi
  fi
  if fuser /dev/rngd/* >/dev/null 2>&1; then
    printf 'A host process owns an RNGD node.\n' >&2
    exit 1
  fi
}

vm_pid=
restore() {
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

run_vm() {
  local mode=$1 index runtime_arg=
  if [[ $mode == runtime ]]; then
    runtime_arg=polytime_runtime=1
    rm -f "$work/trace/runtime-stop"
  fi
  if full_model_mode "$mode"; then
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
    trap restore EXIT INT TERM
    polylogy_acquire 4 "$(basename "$0")"
  else
    [[ -f $initramfs ]] || prepare
  fi
  local -a args=(
    -machine "q35,accel=kvm,kernel-irqchip=$irqchip" -cpu host
    -m "$(case $mode in serve|serve-latest|runtime) echo 104G ;; driver|bandwidth) echo 16G ;; recover|smoke|ssh-smoke) echo 2048 ;; esac)"
    -smp "$(full_model_mode "$mode" && echo "$serve_cpus" || echo 2)"
    -nographic -no-reboot -kernel "$kernel" -initrd "$initramfs"
    -append "console=ttyS0 panic=-1 rdinit=/init $runtime_arg $([[ $mode == smoke ]] && echo official_smoke=1) $([[ $mode == ssh-smoke ]] && echo official_ssh_smoke=1) $([[ $mode == driver ]] && echo official_driver_smoke=1) $([[ $mode == bandwidth ]] && echo official_bandwidth=1) $([[ $mode == recover ]] && echo 'official_recover=1 intel_iommu=on') $([[ $mode == serve-latest ]] && echo official_latest=1) $([[ $bandwidth_before_serve == 1 ]] && serving_mode "$mode" && echo official_bandwidth_before_serve=1) $([[ -n $model_disk ]] && echo official_model_disk=1) $([[ $trace_serve == 1 ]] && echo official_serve_trace=1)"
    -virtfs 'local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot'
    -virtfs "local,path=$work/trace,mount_tag=trace,security_model=none,id=trace"
    -netdev 'user,id=net0,hostfwd=tcp:127.0.0.1:18126-:8000,hostfwd=tcp:127.0.0.1:2296-:22'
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
  if serving_mode "$mode"; then
    rm -f "$work/trace/vm-identity.json"
  fi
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
    if grep -q '^CUSTOM_DRIVER_SERVER_READY' "$work/$mode.log" &&
       [[ -s $work/trace/vm-identity.json ]] &&
       grep -q '^CUSTOM_DRIVER_SERVER_STOPPED' "$work/$mode.log"; then
      return 0
    fi
    printf 'The custom-driver token service ended before readiness.\n' >&2
    return 1
  fi
}

case ${1:-} in
  stage) stage_remote "${2:?Usage: stage LOCAL_FXB}" ;;
  launch)
    stage_remote "${2:?Usage: launch LOCAL_FXB}"
    ssh -o BatchMode=yes "$remote" \
      "sudo -n env $remote_options '$work/run-stage2-own-gpt-fxb-vm.sh' serve"
    ;;
  prepare) [[ $(id -u) == 0 ]]; [[ -s $fxb ]]; prepare ;;
  smoke) run_vm smoke ;;
  ssh-smoke) run_vm ssh-smoke ;;
  driver) run_vm driver ;;
  recover) run_vm recover ;;
  serve) [[ $(id -u) == 0 ]]; run_vm serve ;;
  runtime) [[ $(id -u) == 0 ]]; run_vm runtime ;;
  bandwidth) run_vm bandwidth ;;
  *) printf 'Usage: %s stage|launch LOCAL_FXB | prepare | serve\n' "$0" >&2; exit 2 ;;
esac
