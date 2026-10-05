#!/usr/bin/env bash
set -Eeuo pipefail

# Run FuriosaAI's prebuilt GPT-OSS-120B server inside an isolated Linux VM.
# Invoke on the RNGD host as root after prepare-official-gpt-oss-120b.sh
# transfer and stage-runtime have completed.
work=/mnt/build/official-gpt-oss-vm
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

serving_mode() {
  [[ $1 == serve || $1 == serve-latest ]]
}

card_mode() {
  [[ $1 == driver || $1 == recover ]] || serving_mode "$1"
}

if [[ $(id -u) != 0 ]]; then
  printf 'Run this VM controller with sudo.\n' >&2
  exit 1
fi

prepare() {
  local root=$work/root module source target kind
  mkdir -p "$work" "$root/bin" "$root/modules" "$root/proc" \
    "$root/sys" "$root/dev" "$root/tmp" "$root/run" "$root/hostroot"
  cp /usr/bin/busybox "$root/bin/busybox"
  for command in sh mount insmod mkdir cat grep ip chroot poweroff sleep; do
    ln -sfn busybox "$root/bin/$command"
  done
  : >"$root/modules.list"
  declare -A seen=()
  for module in 9pnet_virtio 9p; do
    while read -r kind source _; do
      [[ $kind == insmod ]] || continue
      [[ -z ${seen[$source]+yes} ]] || continue
      seen[$source]=1
      target=$(basename "${source%.zst}")
      zstd -q -d -c "$source" >"$root/modules/$target"
      printf '/modules/%s\n' "$target" >>"$root/modules.list"
    done < <(modprobe -D "$module")
  done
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
echo OFFICIAL_VM_CHROOT_READY
if grep -q official_smoke=1 /proc/cmdline; then
  chroot /hostroot /bin/bash -lc \
    'test "$(uname -r)" = 6.8.0-136-generic && test -f /mnt/build/prepare-official-gpt-oss-120b.sh && echo OFFICIAL_VM_SMOKE_PASSED'
  chroot /hostroot /usr/bin/env TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache \
    /mnt/build/venvs/furiosa-llm-2026.3.0/bin/python -c \
    'from openai_harmony import HarmonyEncodingName, load_harmony_encoding; load_harmony_encoding(HarmonyEncodingName.HARMONY_GPT_OSS); print("OFFICIAL_VM_HARMONY_CACHE_READY")'
  poweroff -f
fi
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
chroot /hostroot /sbin/modprobe furiosa_rngd
info=$(chroot /hostroot /usr/bin/furiosa-smi info)
printf '%s\n' "$info"
for n in 0 1 2 3; do
  printf '%s\n' "$info" | grep -q "| rngd | npu$n "
done
echo OFFICIAL_VM_DRIVER_READY
if grep -q official_driver_smoke=1 /proc/cmdline; then
  poweroff -f
fi
if grep -q official_latest=1 /proc/cmdline; then
  release=latest
else
  release=stable
fi
if chroot /hostroot /usr/bin/env \
    HOME=/tmp/home XDG_CACHE_HOME=/tmp/cache HF_HOME=/tmp/hf \
    TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache \
    HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1 \
    BIND_HOST=0.0.0.0 OFFICIAL_RELEASE="$release" \
    /bin/bash /mnt/build/prepare-official-gpt-oss-120b.sh serve; then
  server_status=0
else
  server_status=$?
fi
if [ -f /tmp/official-stop-requested ] && \
    { [ "$server_status" -eq 0 ] || [ "$server_status" -eq 143 ]; }; then
  echo "OFFICIAL_VM_SERVER_STOPPED rc=$server_status"
else
  echo "OFFICIAL_VM_SERVER_EXITED rc=$server_status"
fi
poweroff -f
GUEST_INIT
  chmod +x "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  printf 'Prepared %s with %s and the four 9p modules.\n' "$initramfs" "$kernel"
}

check_cards() {
  local mode=$1
  [[ -f $initramfs ]] || prepare
  if [[ $mode == recover ]]; then
    [[ -x /mnt/build/rngd-retire-pe-groups ]]
  fi
  if serving_mode "$mode"; then
    [[ -f /mnt/build/models/furiosa-ai/gpt-oss-120b/model.safetensors.index.json ]]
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
  local mode=$1 index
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
    -machine 'q35,accel=kvm,kernel-irqchip=split' -cpu host
    -m "$(case $mode in serve|serve-latest) echo 104G ;; driver) echo 16G ;; recover|smoke|ssh-smoke) echo 2048 ;; esac)"
    -smp "$(serving_mode "$mode" && echo 16 || echo 2)"
    -nographic -no-reboot -kernel "$kernel" -initrd "$initramfs"
    -append "console=ttyS0 panic=-1 rdinit=/init $([[ $mode == smoke ]] && echo official_smoke=1) $([[ $mode == ssh-smoke ]] && echo official_ssh_smoke=1) $([[ $mode == driver ]] && echo official_driver_smoke=1) $([[ $mode == recover ]] && echo 'official_recover=1 intel_iommu=on') $([[ $mode == serve-latest ]] && echo official_latest=1)"
    -virtfs 'local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap,id=hostroot'
    -netdev 'user,id=net0,hostfwd=tcp:127.0.0.1:18000-:8000,hostfwd=tcp:127.0.0.1:2222-:22'
    -device 'virtio-net-pci,netdev=net0'
  )
  if [[ $mode == recover ]]; then
    args+=(-device 'intel-iommu,intremap=on,caching-mode=on')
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
  if [[ $mode == ssh-smoke ]] && ! grep -q '^OFFICIAL_VM_SSH_READY' "$work/$mode.log"; then
    printf 'The VM did not start the SSH command bridge.\n' >&2
    return 1
  fi
  if [[ $mode == driver ]] && ! grep -q '^OFFICIAL_VM_DRIVER_READY' "$work/$mode.log"; then
    printf 'The four-card VM did not complete driver initialization.\n' >&2
    return 1
  fi
  if [[ $mode == recover ]] && ! grep -q '^OFFICIAL_VM_PE_RECOVERY_COMPLETE' "$work/$mode.log"; then
    printf 'The four-card VM did not retire both PE groups on every card.\n' >&2
    return 1
  fi
  if serving_mode "$mode"; then
    if grep -q '^OFFICIAL_VM_SERVER_STOPPED ' "$work/$mode.log"; then
      return 0
    fi
    printf 'The official model server exited before serving was stopped.\n' >&2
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
  *) printf 'Usage: %s {prepare|smoke|ssh-smoke|driver|recover|serve|serve-latest}\n' "$0" >&2; exit 2 ;;
esac
