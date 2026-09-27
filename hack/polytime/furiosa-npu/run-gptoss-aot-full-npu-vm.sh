#!/usr/bin/env bash
set -Eeuo pipefail

# Serve the pinned full-request GPT-OSS PolyASM image while the four-card
# custom driver VM performs model computation through the token-ID endpoint.
remote=${RNGD_GATEWAY_REMOTE:-furiosa-npu-sandbox}
work=/mnt/build/polytime-gptoss-aot-full-npu-vm
stage=$work/stage
local_stage=/mnt/build/polytime-npu-work/gptoss-aot-full-npu-stage
local_binary=${GPTOSS_AOT_BINARY:-/mnt/build/polytime-npu-work/wasm-direct-aot-npu-gptoss-own-chat-parity-final}
local_image=${GPTOSS_POLYASM_IMAGE:-/mnt/build/polytime-npu-work/gptoss120b-http-own-chat-parity-polyasm64.poly}
model_disk=/mnt/build/custom-gpt-oss-vm/model.ext4
kernel=/boot/vmlinuz-$(uname -r)
initramfs=$work/initramfs.cpio.gz

stage_remote() {
  test -r "$local_binary"
  test -r "$local_image"
  mkdir -p "$local_stage"
  cp "$local_binary" "$local_stage/wasm-direct"
  strip --strip-debug "$local_stage/wasm-direct"
  cp "$local_image" "$local_stage/gpt-oss-120b.poly"
  cp "$0" "$local_stage/run-gptoss-aot-full-npu-vm.sh"
  chmod 755 "$local_stage/run-gptoss-aot-full-npu-vm.sh"
  (cd "$local_stage" && sha256sum wasm-direct gpt-oss-120b.poly >SHA256SUMS)
  ssh -o BatchMode=yes "$remote" "mkdir -p '$stage'"
  scp -q "$local_stage"/{wasm-direct,gpt-oss-120b.poly,SHA256SUMS,run-gptoss-aot-full-npu-vm.sh} "$remote:$stage/"
  ssh -o BatchMode=yes "$remote" \
    "cd '$stage' && sha256sum --check SHA256SUMS && sudo -n '$stage/run-gptoss-aot-full-npu-vm.sh' prepare"
  printf 'GPTOSS_AOT_FULL_NPU_STAGED remote=%s stage=%s\n' "$remote" "$stage"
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
  test -r "$model_disk"
  local root=$work/root
  rm -rf "$root"
  mkdir -p "$root/bin" "$root/usr/bin" "$root/opt/gptoss" \
    "$root/proc" "$root/sys" "$root/dev" "$root/tmp" \
    "$root/mnt/build/models/furiosa-ai/gpt-oss-120b"
  cp /usr/bin/busybox "$root/bin/busybox"
  for applet in sh mount ip sleep poweroff; do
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
  cat >"$root/init" <<'GUEST_INIT'
#!/bin/sh
set -eu
export PATH=/bin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=1G tmpfs /tmp
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  test -b /dev/vda && break
  sleep 1
done
test -b /dev/vda
mount -t ext4 -o ro /dev/vda /mnt/build/models/furiosa-ai/gpt-oss-120b
echo GPTOSS_AOT_MODEL_MOUNTED
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
export POLYTIME_NPU_FUSED_GPT_ENDPOINT=http://10.0.2.2:18083/v1/completions
export POLYTIME_AOT_PROGRESS=1
export WASM_DIRECT_MAX_LOCAL_THREADS=1
echo GPTOSS_AOT_FULL_NPU_GATEWAY_READY
set +e
/usr/bin/wasm-direct gateway --edma-kind blocking --polytime-mode aot \
  --watcher-dir /opt/gptoss --addr 0.0.0.0:8000
status=$?
echo "GPTOSS_AOT_FULL_NPU_GATEWAY_EXIT rc=$status"
poweroff -f
GUEST_INIT
  chmod 755 "$root/init"
  (cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 >"$initramfs")
  sha256sum "$stage"/{wasm-direct,gpt-oss-120b.poly} "$initramfs" >"$work/inputs.sha256"
  printf 'GPTOSS_AOT_FULL_NPU_PREPARED initramfs=%s kernel=%s\n' "$initramfs" "$kernel"
}

serve_remote() {
  test "$(id -u)" = 0
  (cd "$stage" && sha256sum --check SHA256SUMS)
  test -r "$initramfs"
  test -r "$model_disk"
  qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host \
    -m 8G -smp 4 -nographic -no-reboot \
    -kernel "$kernel" -initrd "$initramfs" \
    -drive "if=none,id=modeldisk,file=$model_disk,format=raw,readonly=on,cache=none" \
    -device virtio-blk-pci,drive=modeldisk \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:18050-:8000 \
    -device virtio-net-pci,netdev=net0 \
    -append 'console=ttyS0 panic=-1 rdinit=/init' \
    >"$work/gateway.log" 2>&1
}

case ${1:-} in
  stage) stage_remote ;;
  prepare) prepare_remote ;;
  serve) serve_remote ;;
  *) printf 'Usage: %s {stage|prepare|serve}\n' "$0" >&2; exit 2 ;;
esac
