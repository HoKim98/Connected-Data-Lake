#!/usr/bin/env bash
set -Eeuo pipefail

# Serve the marked Qwen2.5-0.5B PolyASM container through one passed-through RNGD.
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
work=/mnt/build/polytime-qwen-three-card-vm
stage=$work/stage
local_stage=/mnt/build/polytime-npu-work/qwen-three-card-stage
local_binary=${QWEN_WASM_DIRECT_BINARY:-/mnt/build/polytime-npu-work/wasm-direct-batch256-interpreter}
local_image=${QWEN_POLYASM_IMAGE:-/mnt/build/polytime-npu-work/qwen025-http-tile-prefix-large-batch-polyasm64.poly}
local_firmware=/mnt/build/polytime-npu-work/gptoss-guest-marker-direct-stage
model_disk=/mnt/build/polytime-qwen-large-9d-vm/model.ext4
model_source=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct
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

stage_remote() {
  test -r "$local_binary"
  test -r "$local_image"
  test -r "$local_stage/request.json"
  test -r "$local_stage/measure-common-curl.sh"
  test -r "$local_stage/measure-identical.sh"
  mkdir -p "$local_stage"
  cp "$local_binary" "$local_stage/wasm-direct"
  strip --strip-debug "$local_stage/wasm-direct"
  cp "$local_image" "$local_stage/qwen2.5-0.5b.poly"
  cp "$local_firmware/furiosa-opt-bootloader.signed" "$local_stage/bootloader.signed"
  cp "$local_firmware/furiosa-opt-firmware.bin" "$local_stage/firmware.bin"
  cp "$0" "$local_stage/run-qwen-gateway-vm.sh"
  chmod 755 "$local_stage/run-qwen-gateway-vm.sh"
  (cd "$local_stage" && sha256sum wasm-direct qwen2.5-0.5b.poly \
    bootloader.signed firmware.bin request.json measure-common-curl.sh \
    measure-identical.sh >SHA256SUMS)
  ssh -o BatchMode=yes "$remote" "mkdir -p '$stage'"
  scp -q "$local_stage"/{wasm-direct,qwen2.5-0.5b.poly,bootloader.signed,firmware.bin,request.json,measure-common-curl.sh,measure-identical.sh,SHA256SUMS,run-qwen-gateway-vm.sh} "$remote:$stage/"
  ssh -o BatchMode=yes "$remote" \
    "cd '$stage' && sha256sum --check SHA256SUMS && sudo -n '$stage/run-qwen-gateway-vm.sh' prepare"
  printf 'QWEN_GATEWAY_STAGED remote=%s stage=%s\n' "$remote" "$stage"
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
  mkdir -p "$work"
  test -d "$model_source"
  printf '%s  %s\n' \
    '3fd169731d2cbde95e10bf356d66d5997fd885dd8dbb6fb4684da3f23b2585d8' \
    "$model_source/tokenizer.json" \
    '196d341828b6b3fa0921dcda4ca71a4f7808d4d8ab6b628ae498efe8404dadc2' \
    "$model_source/tokenizer-polytime-bpe.bin" | sha256sum --check
  test -r "$model_disk"
  local root=$work/root module source target kind
  rm -rf "$root"
  mkdir -p "$root/bin" "$root/usr/bin" "$root/opt/qwen" \
    "$root/modules" "$root/proc" "$root/sys" "$root/dev" "$root/tmp" \
    "$root/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct"
  cp /usr/bin/busybox "$root/bin/busybox"
  for applet in sh mount insmod cat basename poweroff ip mkdir sleep; do
    ln -s busybox "$root/bin/$applet"
  done
  cp "$stage/wasm-direct" "$root/usr/bin/wasm-direct"
  chmod 755 "$root/usr/bin/wasm-direct"
  copy_dynamic_libraries "$stage/wasm-direct" "$root"
  cp "$stage/qwen2.5-0.5b.poly" "$root/opt/qwen/qwen2.5-0.5b.poly"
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
echo QWEN_GATEWAY_MODEL_MOUNTED
NPU_PCI=
for device in /sys/bus/pci/devices/*; do
  if [ "$(cat "$device/vendor")" = 0x1ed2 ] && \
     [ "$(cat "$device/device")" = 0x0001 ]; then
    if [ -n "$NPU_PCI" ]; then NPU_PCI="$NPU_PCI,"; fi
    NPU_PCI="$NPU_PCI$(basename "$device")"
  fi
done
test -n "$NPU_PCI"
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
export POLYTIME_NPU_PCI="$NPU_PCI"
export POLYTIME_NPU_BOOTLOADER=/opt/qwen/bootloader.signed
export POLYTIME_NPU_FIRMWARE=/opt/qwen/firmware.bin
export POLYTIME_NPU_PE_LOOP=1
export POLYTIME_NPU_BATCH8=1
export WASM_DIRECT_MAX_LOCAL_THREADS=1
echo "QWEN_GATEWAY_PCI $NPU_PCI"
set +e
/usr/bin/wasm-direct gateway --edma-kind blocking --polytime-mode jit \
  --watcher-dir /opt/qwen --addr 0.0.0.0:8000
status=$?
echo "QWEN_GATEWAY_EXIT rc=$status"
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  sha256sum "$stage"/{wasm-direct,qwen2.5-0.5b.poly,bootloader.signed,firmware.bin} \
    "$initramfs" >"$work/inputs.sha256"
  printf 'QWEN_GATEWAY_PREPARED initramfs=%s kernel=%s\n' "$initramfs" "$kernel"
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

serve_remote() {
  test "$(id -u)" = 0
  (cd "$stage" && sha256sum --check SHA256SUMS)
  test -r "$initramfs"
  test -r "$model_disk"
  local card index
  local -a qemu_devices=()
  trap restore_card EXIT INT TERM
  polylogy_acquire 3 "$(basename "$0")"
  for index in "${!cards[@]}"; do
    card=${cards[index]}
    qemu_devices+=(
      -device "pcie-root-port,id=rngd-port-$index,chassis=$((index+1)),slot=$((index+1)),port=$((index+1)),pref64-reserve=128G"
      -device "vfio-pci,host=$card,bus=rngd-port-$index"
    )
  done
  qemu-system-x86_64 \
    -machine q35,accel=kvm,kernel-irqchip=split -cpu host \
    -m 32G -smp 8 -nographic -no-reboot \
    -kernel "$kernel" -initrd "$initramfs" \
    -drive "if=none,id=modeldisk,file=$model_disk,format=raw,readonly=on,cache=none" \
    -device virtio-blk-pci,drive=modeldisk \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:18052-:8000 \
    -device virtio-net-pci,netdev=net0 \
    -device intel-iommu,intremap=on,caching-mode=on \
    "${qemu_devices[@]}" \
    -append 'console=ttyS0 panic=-1 rdinit=/init intel_iommu=on' \
    >"$work/gateway.log" 2>&1 &
  vm_pid=$!
  printf 'QWEN_GATEWAY_VM_PID=%s LOG=%s\n' "$vm_pid" "$work/gateway.log"
  wait "$vm_pid"
  vm_pid=
  if grep -q '^QWEN_GATEWAY_EXIT rc=' "$work/gateway.log" && \
     ! grep -q '^QWEN_GATEWAY_EXIT rc=0' "$work/gateway.log"; then
    return 1
  fi
}

case ${1:-} in
  stage) stage_remote ;;
  prepare) prepare_remote ;;
  serve) serve_remote ;;
  *) printf 'Usage: %s {stage|prepare|serve}\n' "$0" >&2; exit 2 ;;
esac
