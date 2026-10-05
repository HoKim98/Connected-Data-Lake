#!/usr/bin/env bash
set -Eeuo pipefail

# Serve the marked Qwen2.5-0.5B PolyASM container through one passed-through RNGD.
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
work=${QWEN_AOT_WORK:-/mnt/build/polytime-qwen-aot-9e-vm}
stage=$work/stage
local_stage=${QWEN_AOT_STAGE:-/mnt/build/polytime-npu-work/qwen-aot-9e-stage}
local_binary=${QWEN_AOT_BINARY:-/mnt/build/polytime-npu-work/wasm-direct-aot-npu-direct-matvec}
local_image=${QWEN_POLYASM_IMAGE:-/mnt/build/polytime-npu-work/qwen025-http-direct-matvec-sse-polyasm64.poly}
local_firmware=/mnt/build/polytime-npu-work/gptoss-guest-marker-direct-stage
model_disk=${QWEN_AOT_MODEL_DISK:-/mnt/build/polytime-qwen-large-9d-vm/model.ext4}
model_source=${QWEN_AOT_MODEL_SOURCE:-/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct}
# QWEN_AOT_CARD names the card polylogy grants; empty takes any free card.
card=${QWEN_AOT_CARD:-}
host_port=${QWEN_AOT_PORT:-18049}
transport=${QWEN_AOT_TRANSPORT:-direct}
own_module=${QWEN_AOT_OWN_MODULE:-}
pes=${QWEN_AOT_PES:-1}
grouped_dpe=${QWEN_AOT_GROUPED_DPE:-0}
grouped_loop=${QWEN_AOT_GROUPED_LOOP:-0}
grouped_loop_pe8=${QWEN_AOT_GROUPED_LOOP_PE8:-0}
tile_fp64_expected=${QWEN_AOT_TILE_FP64_EXPECTED:-0}
tile_fp64_primary=${QWEN_AOT_TILE_FP64_PRIMARY:-0}
tile_fp64_batch=${QWEN_AOT_TILE_FP64_BATCH:-0}
tile_fp64_vector_products=${QWEN_AOT_TILE_FP64_VECTOR_PRODUCTS:-0}
partial_cert=${QWEN_AOT_PARTIAL_CERT:-0}
huge_scratch=${QWEN_AOT_HUGE_SCRATCH:-0}
guest_module_source=${QWEN_AOT_GUEST_MODULE_SOURCE:-remote}
case $transport in direct|own) ;; *) echo "QWEN_AOT_TRANSPORT requires direct or own" >&2; exit 2 ;; esac
case $pes in 1|4|8) ;; *) echo "QWEN_AOT_PES requires 1, 4 or 8" >&2; exit 2 ;; esac
case $grouped_dpe in 0|1) ;; *) echo "QWEN_AOT_GROUPED_DPE requires 0 or 1" >&2; exit 2 ;; esac
case $grouped_loop in 0|1) ;; *) echo "QWEN_AOT_GROUPED_LOOP requires 0 or 1" >&2; exit 2 ;; esac
case $grouped_loop_pe8 in 0|1) ;; *) echo "QWEN_AOT_GROUPED_LOOP_PE8 requires 0 or 1" >&2; exit 2 ;; esac
case $tile_fp64_expected in 0|1) ;; *) echo "QWEN_AOT_TILE_FP64_EXPECTED requires 0 or 1" >&2; exit 2 ;; esac
case $tile_fp64_primary in 0|1) ;; *) echo "QWEN_AOT_TILE_FP64_PRIMARY requires 0 or 1" >&2; exit 2 ;; esac
case $tile_fp64_batch in 0|1) ;; *) echo "QWEN_AOT_TILE_FP64_BATCH requires 0 or 1" >&2; exit 2 ;; esac
case $tile_fp64_vector_products in 0|1) ;; *) echo "QWEN_AOT_TILE_FP64_VECTOR_PRODUCTS requires 0 or 1" >&2; exit 2 ;; esac
case $partial_cert in 0|1) ;; *) echo "QWEN_AOT_PARTIAL_CERT requires 0 or 1" >&2; exit 2 ;; esac
case $huge_scratch in 0|1) ;; *) echo "QWEN_AOT_HUGE_SCRATCH requires 0 or 1" >&2; exit 2 ;; esac
case $guest_module_source in local|remote) ;; *) echo "QWEN_AOT_GUEST_MODULE_SOURCE requires local or remote" >&2; exit 2 ;; esac
kernel=${QWEN_AOT_KERNEL:-}
if [[ -z $kernel ]]; then
  case ${1:-} in
    stage) kernel=/boot/vmlinuz-$(ssh -o BatchMode=yes "$remote" uname -r) ;;
    *) kernel=/boot/vmlinuz-$(uname -r) ;;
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
  test -r "$local_stage/request.json"
  test -r "$local_stage/measure-common-curl.sh"
  test -r "$local_stage/measure-identical.sh"
  mkdir -p "$local_stage"
  cp "$local_binary" "$local_stage/wasm-direct"
  strip --strip-debug "$local_stage/wasm-direct"
  cp "$local_image" "$local_stage/qwen2.5-0.5b.poly"
  cp "$local_firmware/furiosa-opt-bootloader.signed" "$local_stage/bootloader.signed"
  cp "$local_firmware/furiosa-opt-firmware.bin" "$local_stage/firmware.bin"
  if [[ $transport == own ]]; then
    test -r "$own_module"
    cp "$own_module" "$local_stage/furiosa_rngd.ko"
  else
    rm -f "$local_stage/furiosa_rngd.ko"
  fi
  rm -f "$local_stage"/guest-*.ko "$local_stage/guest-modules.list"
  local guest_modules=()
  if [[ $transport == direct && $guest_module_source == local ]]; then
    declare -A guest_seen=()
    : >"$local_stage/guest-modules.list"
    local module kind source target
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
      done < <(modprobe -D "$module")
    done
  fi
  cp "$0" "$local_stage/run-qwen-gateway-vm.sh"
  chmod 755 "$local_stage/run-qwen-gateway-vm.sh"
  local files=(wasm-direct qwen2.5-0.5b.poly bootloader.signed firmware.bin \
    request.json measure-common-curl.sh measure-identical.sh run-qwen-gateway-vm.sh)
  if [[ $transport == own ]]; then files+=(furiosa_rngd.ko); fi
  if [[ $transport == direct && $guest_module_source == local ]]; then
    files+=(guest-modules.list)
    files+=("${guest_modules[@]}")
  fi
  (cd "$local_stage" && sha256sum "${files[@]}" >SHA256SUMS)
  ssh -o BatchMode=yes "$remote" \
    "mkdir -p '$stage' && rm -f '$stage'/guest-*.ko '$stage'/guest-modules.list"
  local paths=()
  for file in "${files[@]}" SHA256SUMS; do paths+=("$local_stage/$file"); done
  scp -q "${paths[@]}" "$remote:$stage/"
  if [[ $transport == direct ]]; then
    ssh -o BatchMode=yes "$remote" "rm -f '$stage/furiosa_rngd.ko'"
  fi
  ssh -o BatchMode=yes "$remote" \
    "cd '$stage' && sha256sum --check SHA256SUMS && sudo -n env QWEN_AOT_WORK='$work' QWEN_AOT_CARD='$card' QWEN_AOT_PORT='$host_port' QWEN_AOT_TRANSPORT='$transport' QWEN_AOT_PES='$pes' QWEN_AOT_GROUPED_DPE='$grouped_dpe' QWEN_AOT_GROUPED_LOOP='$grouped_loop' QWEN_AOT_GROUPED_LOOP_PE8='$grouped_loop_pe8' QWEN_AOT_TILE_FP64_EXPECTED='$tile_fp64_expected' QWEN_AOT_TILE_FP64_PRIMARY='$tile_fp64_primary' QWEN_AOT_TILE_FP64_BATCH='$tile_fp64_batch' QWEN_AOT_TILE_FP64_VECTOR_PRODUCTS='$tile_fp64_vector_products' QWEN_AOT_PARTIAL_CERT='$partial_cert' QWEN_AOT_HUGE_SCRATCH='$huge_scratch' QWEN_AOT_KERNEL='$kernel' '$stage/run-qwen-gateway-vm.sh' prepare"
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
  cp "$stage/qwen2.5-0.5b.poly" "$root/opt/qwen/qwen2.5-0.5b.poly"
  cp "$stage/bootloader.signed" "$root/opt/qwen/bootloader.signed"
  cp "$stage/firmware.bin" "$root/opt/qwen/firmware.bin"
  if [[ $transport == own ]]; then
    test -r "$stage/furiosa_rngd.ko"
    cp "$stage/furiosa_rngd.ko" "$root/modules/furiosa_rngd.ko"
    : >"$root/opt/qwen/own-driver"
  fi
  if [[ $pes == 4 ]]; then : >"$root/opt/qwen/pe4"; fi
  printf '%s\n' "$pes" >"$root/opt/qwen/pe-count"
  if [[ $grouped_dpe == 1 ]]; then : >"$root/opt/qwen/grouped-dpe"; fi
  if [[ $grouped_loop == 1 ]]; then : >"$root/opt/qwen/grouped-loop"; fi
  if [[ $grouped_loop_pe8 == 1 ]]; then : >"$root/opt/qwen/grouped-loop-pe8"; fi
  if [[ $tile_fp64_expected == 1 ]]; then : >"$root/opt/qwen/tile-fp64-expected"; fi
  if [[ $tile_fp64_primary == 1 ]]; then : >"$root/opt/qwen/tile-fp64-primary"; fi
  if [[ $tile_fp64_batch == 1 ]]; then : >"$root/opt/qwen/tile-fp64-batch"; fi
  if [[ $tile_fp64_vector_products == 1 ]]; then : >"$root/opt/qwen/tile-fp64-vector-products"; fi
  if [[ $partial_cert == 1 ]]; then : >"$root/opt/qwen/partial-cert"; fi
  if [[ $huge_scratch == 1 ]]; then : >"$root/opt/qwen/huge-scratch"; fi
  : >"$root/modules.list"
  declare -A seen=()
  local modules=()
  if [[ $transport == direct ]]; then
    modules=(iommufd irqbypass vfio vfio_iommu_type1 vfio-pci-core vfio-pci)
  fi
  if [[ $transport == direct && -r $stage/guest-modules.list ]]; then
    while read -r target; do
      test -r "$stage/$target"
      cp "$stage/$target" "$root/modules/${target#guest-}"
      printf '/modules/%s\n' "${target#guest-}" >>"$root/modules.list"
    done <"$stage/guest-modules.list"
  else
    for module in "${modules[@]}"; do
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
if [ -f /opt/qwen/own-driver ]; then
  insmod /modules/furiosa_rngd.ko
  echo QWEN_GATEWAY_OWN_DRIVER_MODULE_LOADED
fi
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
    NPU_PCI=$(basename "$device")
    break
  fi
done
test -n "$NPU_PCI"
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
if [ -f /opt/qwen/own-driver ]; then
  export POLYTIME_NPU_DRIVER_CHIPS=0
  echo "QWEN_GATEWAY_OWN_DRIVER chip=0 pci=$NPU_PCI"
else
  export POLYTIME_NPU_PCI="$NPU_PCI"
  echo "QWEN_GATEWAY_DIRECT_PCI $NPU_PCI"
fi
export POLYTIME_NPU_PES=$(cat /opt/qwen/pe-count)
echo QWEN_GATEWAY_PE_GROUP pes=$POLYTIME_NPU_PES
export POLYTIME_NPU_BOOTLOADER=/opt/qwen/bootloader.signed
export POLYTIME_NPU_FIRMWARE=/opt/qwen/firmware.bin
export POLYTIME_NPU_PE_LOOP=1
export POLYTIME_NPU_BATCH8=1
export POLYTIME_NPU_PROFILE=1
export POLYTIME_NPU_CACHE_TASKS=1
if [ -f /opt/qwen/tile-fp64-expected ]; then
  export POLYTIME_NPU_TILE_FP64_EXPECTED=1
fi
if [ -f /opt/qwen/tile-fp64-primary ]; then
  export POLYTIME_NPU_TILE_FP64_PRIMARY=1
fi
if [ -f /opt/qwen/tile-fp64-batch ]; then
  export POLYTIME_NPU_TILE_FP64_BATCH=1
fi
if [ -f /opt/qwen/tile-fp64-vector-products ]; then
  export POLYTIME_NPU_TILE_FP64_VECTOR_PRODUCTS=1
fi
if [ -f /opt/qwen/partial-cert ]; then
  export POLYTIME_NPU_PARTIAL_CERT=1
fi
if [ -f /opt/qwen/huge-scratch ]; then
  export POLYTIME_NPU_HUGE_SCRATCH=1
fi
if [ -f /opt/qwen/grouped-dpe ]; then
  export POLYTIME_NPU_VERIFIED_TEMPORAL=1
  export POLYTIME_NPU_GROUPED_DPE=1
  echo QWEN_GATEWAY_VERIFIED_GROUPED_DPE groups=2
fi
if [ -f /opt/qwen/grouped-loop ]; then
  export POLYTIME_NPU_GROUPED_LOOP=1
  echo QWEN_GATEWAY_GROUPED_LOOP=1
fi
if [ -f /opt/qwen/grouped-loop-pe8 ]; then
  export POLYTIME_NPU_GROUPED_LOOP_PE8=1
  echo QWEN_GATEWAY_GROUPED_LOOP_PE8=1
fi
export POLYTIME_AOT_PROGRESS=1
export WASM_DIRECT_MAX_LOCAL_THREADS=1
set +e
/usr/bin/wasm-direct gateway --edma-kind blocking --polytime-mode aot \
  --watcher-dir /opt/qwen --addr 0.0.0.0:8000
status=$?
echo "QWEN_GATEWAY_EXIT rc=$status"
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  printf '%s\n' "$kernel" >"$work/kernel.path"
  sha256sum "$stage"/{wasm-direct,qwen2.5-0.5b.poly,bootloader.signed,firmware.bin} \
    "$initramfs" "$kernel" >"$work/inputs.sha256"
  if [[ $transport == own ]]; then
    sha256sum "$stage/furiosa_rngd.ko" >>"$work/inputs.sha256"
  fi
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
  kernel=$(<"$work/kernel.path")
  sha256sum --check "$work/inputs.sha256"
  test -r "$kernel"
  test -r "$initramfs"
  test -r "$model_disk"
  trap restore_card EXIT INT TERM
  polylogy_acquire 1 "$(basename "$0")" "$card"
  card=${cards[0]}
  test "$(cat "/sys/bus/pci/devices/$card/reset_method")" = flr
  polylogy_reset "$card"
  printf 'QWEN_GATEWAY_CARD_FLR %s method=flr driver=vfio-pci\n' "$card"
  qemu-system-x86_64 \
    -machine q35,accel=kvm,kernel-irqchip=split -cpu host \
    -m 32G -smp 8 -nographic -no-reboot \
    -kernel "$kernel" -initrd "$initramfs" \
    -drive "if=none,id=modeldisk,file=$model_disk,format=raw,readonly=on,cache=none" \
    -device virtio-blk-pci,drive=modeldisk \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:${host_port}-:8000 \
    -device virtio-net-pci,netdev=net0 \
    -device intel-iommu,intremap=on,caching-mode=on \
    -device pcie-root-port,id=rngd-port-0,chassis=1,slot=1,port=1,pref64-reserve=128G \
    -device "vfio-pci,host=$card,bus=rngd-port-0" \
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
