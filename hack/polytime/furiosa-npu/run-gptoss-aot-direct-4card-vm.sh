#!/usr/bin/env bash
set -Eeuo pipefail

# Serve the GPT-OSS guest's marked matrix products through direct RNGD
# PCI/DMA/ring sessions in a four-card VFIO VM.
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
work=/mnt/build/polytime-gptoss-aot-direct-4card-vm
stage=$work/stage
local_stage=/mnt/build/polytime-npu-work/gptoss-aot-direct-4card-stage
local_binary=${GPTOSS_AOT_BINARY:-/mnt/build/polytime-npu-work/wasm-direct-aot-npu-v15}
local_image=${GPTOSS_POLYASM_IMAGE:-/mnt/build/polytime-npu-work/gptoss-http-direct-mxfp4-prefetch-token4-v13.poly}
local_firmware=/mnt/build/polytime-npu-work/gptoss-guest-marker-direct-stage
model_disk=/mnt/build/custom-gpt-oss-vm/model.ext4
# The cards a serve leases: four, one for serve-one.
card_count=4
guest_module_source=${GPTOSS_DIRECT_GUEST_MODULE_SOURCE:-remote}
case $guest_module_source in local|remote) ;; *) echo 'GPTOSS_DIRECT_GUEST_MODULE_SOURCE requires local or remote' >&2; exit 2 ;; esac
kernel=${GPTOSS_DIRECT_KERNEL:-}
if [[ -z $kernel ]]; then
  case ${1:-} in
    stage) kernel=/boot/vmlinuz-$(ssh -o BatchMode=yes "$remote" uname -r) ;;
    *)
      if [[ -r $stage/guest-kernel.path ]]; then
        kernel=$(<"$stage/guest-kernel.path")
      else
        kernel=/boot/vmlinuz-$(uname -r)
      fi
      ;;
  esac
fi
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

# Resets one leased card through polylogy: unbind, the reset its method names, and vfio-pci again.
polylogy_reset() {
  local outcomes
  outcomes=$(polylogy "$(jq -cn --arg card "$1" '{op: "act", actions: [{op: "unbind", function: $card},
    {op: "reset", function: $card}, {op: "bind", function: $card, driver: "vfio-pci"}]}')")
  if ! jq -e 'all(.[]; has("error") | not)' <<<"$outcomes" >/dev/null; then
    printf 'polylogy reset %s: %s\n' "$1" "$(jq -c '[.[] | select(has("error"))]' <<<"$outcomes")" >&2
    return 1
  fi
}

stage_remote() {
  test -r "$local_binary"
  test -r "$local_image"
  test -r "$local_firmware/furiosa-opt-bootloader.signed"
  test -r "$local_firmware/furiosa-opt-firmware.bin"
  mkdir -p "$local_stage"
  cp "$local_binary" "$local_stage/wasm-direct"
  strip --strip-debug "$local_stage/wasm-direct"
  cp "$local_image" "$local_stage/gpt-oss-120b.poly"
  cp "$local_firmware/furiosa-opt-bootloader.signed" "$local_stage/bootloader.signed"
  cp "$local_firmware/furiosa-opt-firmware.bin" "$local_stage/firmware.bin"
  printf '%s\n' "$kernel" >"$local_stage/guest-kernel.path"
  rm -f "$local_stage"/guest-*.ko "$local_stage/guest-modules.list"
  local guest_modules=()
  if [[ $guest_module_source == local ]]; then
    declare -A guest_seen=()
    : >"$local_stage/guest-modules.list"
    local module kind source target release
    release=${kernel##*vmlinuz-}
    test -d "/lib/modules/$release"
    for module in iommufd irqbypass vfio vfio_iommu_type1 vfio-pci-core vfio-pci; do
      while read -r kind source _; do
        [[ $kind == insmod ]] || continue
        [[ -z ${guest_seen[$source]+yes} ]] || continue
        guest_seen[$source]=1
        target=guest-$(basename "${source%.zst}")
        if [[ $source == *.zst ]]; then
          zstd -q -d -c "$source" >"$local_stage/$target"
        else
          cp "$source" "$local_stage/$target"
        fi
        printf '%s\n' "$target" >>"$local_stage/guest-modules.list"
        guest_modules+=("$target")
      done < <(modprobe -S "$release" -D "$module")
    done
  fi
  cp "$0" "$local_stage/run-aot-direct-4card-vm.sh"
  chmod 755 "$local_stage/run-aot-direct-4card-vm.sh"
  local files=(wasm-direct gpt-oss-120b.poly bootloader.signed firmware.bin
    guest-kernel.path run-aot-direct-4card-vm.sh)
  if [[ $guest_module_source == local ]]; then
    files+=(guest-modules.list)
    files+=("${guest_modules[@]}")
  fi
  (cd "$local_stage" && sha256sum "${files[@]}" >SHA256SUMS)
  ssh -o BatchMode=yes "$remote" "mkdir -p '$stage' && rm -f '$stage'/guest-*.ko '$stage'/guest-modules.list"
  local paths=()
  for file in "${files[@]}" SHA256SUMS; do paths+=("$local_stage/$file"); done
  scp -q "${paths[@]}" "$remote:$stage/"
  ssh -o BatchMode=yes "$remote" \
    "cd '$stage' && sha256sum --check SHA256SUMS && sudo -n '$stage/run-aot-direct-4card-vm.sh' prepare"
  printf 'GPTOSS_AOT_DIRECT_4CARD_STAGED remote=%s stage=%s\n' "$remote" "$stage"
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
  test -r "$kernel"
  test -r "$model_disk"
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
  : >"$root/modules.list"
  declare -A seen=()
  if [[ -r $stage/guest-modules.list ]]; then
    while read -r target; do
      test -r "$stage/$target"
      cp "$stage/$target" "$root/modules/${target#guest-}"
      printf '/modules/%s\n' "${target#guest-}" >>"$root/modules.list"
    done <"$stage/guest-modules.list"
  else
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
  fi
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
if /bin/busybox grep -q polytime_direct_npu=1 /proc/cmdline; then
  test "$NPU_COUNT" -ge 1
  export POLYTIME_NPU_PCI="$NPU_PCI"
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
  echo "GPTOSS_AOT_DIRECT_PCI $NPU_PCI"
else
  echo GPTOSS_AOT_PORTABLE_CPU
fi
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
export POLYTIME_AOT_PROGRESS=1
export WASM_DIRECT_MAX_LOCAL_THREADS=1
echo GPTOSS_AOT_DIRECT_GATEWAY_READY
set +e
/usr/bin/wasm-direct gateway --edma-kind blocking --polytime-mode aot \
  --watcher-dir /opt/gptoss --addr 0.0.0.0:8000
status=$?
echo "GPTOSS_AOT_DIRECT_GATEWAY_EXIT rc=$status"
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  sha256sum "$stage"/{wasm-direct,gpt-oss-120b.poly,bootloader.signed,firmware.bin} "$initramfs" >"$work/inputs.sha256"
  printf 'GPTOSS_AOT_DIRECT_PREPARED initramfs=%s kernel=%s\n' "$initramfs" "$kernel"
}

vm_pid=
restore_cards() {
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
  test -r "$kernel"
  test -r "$initramfs"
  test -r "$model_disk"
  local card index
  local forward_port=${GPTOSS_DIRECT_FORWARD_PORT:-18050}
  local guest_log=${GPTOSS_DIRECT_LOG:-gateway.log}
  trap restore_cards EXIT INT TERM
  polylogy_acquire "$card_count" "$(basename "$0")"
  for card in "${cards[@]}"; do
    polylogy_reset "$card"
  done
  local -a pci_args=()
  local trace_flag=
  if [[ ${GPTOSS_DIRECT_TRACE_EVERY:-0} == 1 ]]; then
    trace_flag=' polytime_npu_trace_every=1'
  fi
  if [[ ${GPTOSS_DIRECT_VERIFY_BOUNDARY:-0} == 1 ]]; then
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
    -append "console=ttyS0 panic=-1 rdinit=/init intel_iommu=on polytime_direct_npu=1${trace_flag}" \
    >"$work/$guest_log" 2>&1 &
  vm_pid=$!
  wait "$vm_pid"
  vm_pid=
}

serve_one_remote() {
  card_count=1
  GPTOSS_DIRECT_FORWARD_PORT=18052
  GPTOSS_DIRECT_LOG=one-card.log
  serve_remote
}

serve_portable_remote() {
  test "$(id -u)" = 0
  (cd "$stage" && sha256sum --check SHA256SUMS)
  test -r "$initramfs"
  test -r "$model_disk"
  qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host \
    -m 32G -smp 8 -nographic -no-reboot \
    -kernel "$kernel" -initrd "$initramfs" \
    -drive "if=none,id=modeldisk,file=$model_disk,format=raw,readonly=on,cache=none" \
    -device virtio-blk-pci,drive=modeldisk \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:18051-:8000 \
    -device virtio-net-pci,netdev=net0 \
    -append 'console=ttyS0 panic=-1 rdinit=/init' \
    >"$work/portable.log" 2>&1
}

case ${1:-} in
  stage) stage_remote ;;
  prepare) prepare_remote ;;
  serve) serve_remote ;;
  serve-one) serve_one_remote ;;
  serve-portable) serve_portable_remote ;;
  *) printf 'Usage: %s {stage|prepare|serve|serve-one|serve-portable}\n' "$0" >&2; exit 2 ;;
esac
