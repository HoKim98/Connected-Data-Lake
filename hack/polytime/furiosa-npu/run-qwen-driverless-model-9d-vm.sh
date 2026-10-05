#!/usr/bin/env bash
set -Eeuo pipefail

# Run the published BF16 Qwen graph through RNGD BARs, PLDA DMA and PE rings.
# The Linux guest binds only vfio-pci; rngd-qwen selects Session::open_virt.
remote=${RNGD_REMOTE:-furiosa-npu-sandbox}
work=/mnt/build/polytime-qwen-driverless-9d-vm
stage=$work/stage
model_disk=/mnt/build/polytime-qwen-large-9d-vm/model.ext4
kernel=/boot/vmlinuz-$(uname -r)
binary=${RNGD_9D_BINARY:-/mnt/build/connected-data-lake/target/debug/examples/rngd-qwen}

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

run_remote() {
  local card vm_status=0
  test -r "$work/initramfs.cpio.gz"
  test -r "$model_disk"
  trap restore_card EXIT INT TERM
  polylogy_acquire 1 "$(basename "$0")"
  card=${cards[0]}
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
