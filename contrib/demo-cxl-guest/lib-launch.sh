#!/usr/bin/env bash
# lib-launch.sh — shared launcher for both VMs. run-vm1.sh / run-vm2.sh set
# VM_INDEX (1 or 2) and then source this file.
#
# The QEMU topology below is the one validated in this session against
# qemu-system-x86_64 8.2.2 (all devices realize with no error):
#
#   main guest RAM   -> memory-backend-file (this VM's slice of the plane)
#                       bound as the machine RAM via -machine memory-backend=
#   shared region    -> memory-backend-file (the plane's shared slice, share=on)
#                       exposed as a CXL Type-3 *volatile* device behind
#                       pxb-cxl + cxl-rp, mapped by a CXL Fixed Memory Window.
#
# Both VMs use DIFFERENT RAM offsets (private, non-overlapping) but the SAME
# shared offset (genuinely shared bytes). That is what makes, from each guest's
# point of view, its whole RAM live in the CXL plane while the shared slice is
# the cross-VM channel.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
# shellcheck source=env.sh
source "$HERE/env.sh"

QEMU="${QEMU:-qemu-system-x86_64}"
command -v "$QEMU" >/dev/null 2>&1 || {
  echo "ERROR: $QEMU not found in PATH." >&2
  echo "Install a QEMU (>= 8) built with CXL support, or set QEMU=/path/to/qemu-system-x86_64." >&2
  exit 1
}

# APPEND='panic=-1 quiet init=/bin/bash -- -c "mount /dev/sda1 /mnt && cp /mnt/entrypoint.sh /usr/local/bin/entrypoint.sh && cp /mnt/init.sh /usr/local/bin/init.sh && umount /mnt && exec /usr/local/bin/init.sh"'

# ---- pick this VM's parameters ---------------------------------------------
case "${VM_INDEX:?set VM_INDEX to 1 or 2}" in
  1) RAM_OFF=$VM1_RAM_OFF; DISK="$VM1_DISK"; SSHP=$VM1_SSH; MAC="52:54:00:00:c0:01" ;;
  2) RAM_OFF=$VM2_RAM_OFF; DISK="$VM2_DISK"; SSHP=$VM2_SSH; MAC="52:54:00:00:c0:02" ;;
  *) echo "VM_INDEX must be 1 or 2" >&2; exit 1 ;;
esac

# ---- preconditions ----------------------------------------------------------
if [[ ! -e "$PLANE" ]]; then
  echo "ERROR: plane file '$PLANE' does not exist. Create it first:" >&2
  echo "  $HERE/00-make-plane.sh" >&2
  exit 1
fi
plane_sz=$(stat -c %s "$PLANE")
if [[ "$plane_sz" != "$PLANE_B" ]]; then
  echo "ERROR: plane size mismatch (file=$plane_sz expected=$PLANE_B)." >&2
  echo "The plane was made with different VM_RAM/SHARED values. Re-run 00-make-plane.sh after removing it." >&2
  exit 1
fi

# generous hotplug ceiling; CXL FMW address space is separate from this.
MAXMEM_G=$(( (PLANE_B + (1<<30) - 1) / (1<<30) + 1 ))

# ---- accel-dependent CPU ----------------------------------------------------
if [[ "$ACCEL" == "auto" ]]; then
  if [[ -e /dev/kvm && -w /dev/kvm ]]; then ACCEL=kvm; else ACCEL=tcg; fi
  echo ">>> ACCEL=auto resolved to '$ACCEL'"
fi
if [[ "$ACCEL" == "kvm" ]]; then
  if [[ ! -e /dev/kvm ]]; then
    echo "ERROR: ACCEL=kvm but /dev/kvm is absent. Use a KVM-capable host, or set ACCEL=tcg (slow)." >&2
    exit 1
  fi
  CPU="host"
else
  CPU="max"
fi

# ---- boot source ------------------------------------------------------------
# Priority:
#   1. a built image bundle (images/bundle.env from build-guest-image.sh):
#      direct-kernel boot with a per-VM qcow2 overlay as the root disk.
#   2. VM*_DISK : a pre-built bootable disk image.
#   3. KERNEL [+INITRD] : external kernel with an initramfs root (no disk).
IMAGE_DIR="${IMAGE_DIR:-$ROOT/images}"
BOOT_ARGS=()
if [[ -n "$DISK" && -n "$KERNEL" && -f "$IMAGE_DIR/bundle.env" ]]; then
  # shellcheck source=/dev/null
  source "$IMAGE_DIR/bundle.env"
  # bundle.env stores bare file names; resolve them against the bundle dir so the
  # images/ folder is relocatable.
  GUEST_KERNEL="$IMAGE_DIR/${GUEST_KERNEL##*/}"
  GUEST_INITRD="$IMAGE_DIR/${GUEST_INITRD##*/}"
  eval "VMDISK=\${GUEST_DISK${VM_INDEX}}"
  VMDISK="$IMAGE_DIR/${VMDISK##*/}"
  for f in "$GUEST_KERNEL" "$GUEST_INITRD" "$VMDISK"; do
    [[ -e "$f" ]] || { echo "ERROR: bundle file missing: $f (rebuild with build-guest-image.sh)" >&2; exit 1; }
  done
  BOOT_ARGS+=(
    -kernel "$GUEST_KERNEL" -initrd "$GUEST_INITRD"
    -append "root=${ROOT_DEV} rw console=ttyS0,115200 ${APPEND}"
    -drive "file=${VMDISK},if=none,id=hd0,format=qcow2"
    -device virtio-blk-pci,drive=hd0,bus=pcie.0
  )
  echo ">>> boot: built image bundle — disk ${VMDISK##*/} as ${ROOT_DEV} | guest login: ${GUEST_LOGIN:-root}"
elif [[ -n "$DISK" ]]; then
  [[ -e "$DISK" ]] || { echo "ERROR: VM${VM_INDEX} disk '$DISK' not found." >&2; exit 1; }
  case "$DISK" in
    *.qcow2) DFMT=qcow2 ;;
    *)       DFMT=raw ;;
  esac
  BOOT_ARGS+=( -drive "file=${DISK},if=none,id=hd0,format=${DFMT}" -device virtio-blk-pci,drive=hd0,bus=pcie.0 )
  echo ">>> boot: disk image $DISK (assumed self-bootable, exposed as /dev/vda)"
elif [[ -n "$KERNEL" ]]; then
  [[ -e "$KERNEL" ]] || { echo "ERROR: KERNEL '$KERNEL' not found." >&2; exit 1; }
  BOOT_ARGS+=( -kernel "$KERNEL" -append "$APPEND" )
  [[ -n "$INITRD" ]] && BOOT_ARGS+=( -initrd "$INITRD" )
  echo ">>> boot: external kernel $KERNEL (initramfs root)"
else
  echo "ERROR: no boot source. Either build one:" >&2
  echo "         sudo ./build-guest-image.sh        # creates images/ bundle, then this 'just works'" >&2
  echo "       or export VM${VM_INDEX}_DISK=<image>, or KERNEL=<bzImage> [INITRD=<initramfs>]." >&2
  exit 1
fi

# ---- application delivery: read-only 9p share (NOT baked into the image) -------
# The app binary lives on the host and is presented to the guest at /opt/cxl.
# Refresh it from the latest release build when available.
SHARE_DIR="${SHARE_DIR:-$ROOT/share}"
SHARE_ARGS=()
mkdir -p "$SHARE_DIR"
if [[ -x "$ROOT/target/release/cxl-ipc" ]]; then
  cp -f "$ROOT/target/release/cxl-ipc" "$SHARE_DIR/cxl-ipc"
fi
if [[ -e "$SHARE_DIR/cxl-ipc" ]]; then
  SHARE_ARGS=(
    -fsdev "local,id=appfs,path=${SHARE_DIR},security_model=none,readonly=on"
    -device virtio-9p-pci,fsdev=appfs,mount_tag=cxlhost,bus=pcie.0
  )
  echo ">>> app share: ${SHARE_DIR} -> guest /opt/cxl (read-only 9p); run /opt/cxl/cxl-ipc in-guest"
else
  echo ">>> NOTE: no cxl-ipc in ${SHARE_DIR} and no release build found; guest /opt/cxl will be empty." >&2
  echo ">>>       build it on the host:  cargo build --release   (then re-launch)" >&2
fi

echo ">>> launching VM${VM_INDEX}"
print_layout
echo ">>> this VM: RAM slice offset=$RAM_OFF size=$VM_RAM | shared slice offset=$SHARED_OFF size=$SHARED"
echo ">>> ssh:  ssh -p ${SSHP} <user>@127.0.0.1     (or ./connect.sh ${VM_INDEX} user)"
CONSOLE_LOG="${CONSOLE_LOG:-$ROOT/vm${VM_INDEX}-console.log}"
echo ">>> console (serial+monitor) is mirrored to: ${CONSOLE_LOG}"
echo ">>>   if ssh fails, that file shows whether the guest reached 'cxlguest login:' and got an IP."
echo

# stdio carries both the serial console and the QEMU monitor (Ctrl-a c to switch),
# and is mirrored to CONSOLE_LOG so a failed boot is recoverable for diagnosis.
exec "$QEMU" \
  -machine q35,cxl=on,memory-backend=ram0,accel="$ACCEL" \
  -cpu "$CPU" \
  -smp "$SMP" \
  -m "${VM_RAM},slots=8,maxmem=${MAXMEM_G}G" \
  -object "memory-backend-file,id=ram0,mem-path=${PLANE},offset=${RAM_OFF},size=${VM_RAM},share=on" \
  -object "memory-backend-file,id=cxlmem,mem-path=${PLANE},offset=${SHARED_OFF},size=${SHARED},share=on" \
  -device pxb-cxl,id=cxl.0,bus=pcie.0,bus_nr=52 \
  -device cxl-rp,id=rp0,bus=cxl.0,chassis=0,port=0,slot=0 \
  -device cxl-type3,bus=rp0,volatile-memdev=cxlmem,id=cxl0 \
  -M cxl-fmw.0.targets.0=cxl.0,cxl-fmw.0.size="${CFMW_B}" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHP}-:22" \
  -device virtio-net-pci,netdev=net0,mac="$MAC",bus=pcie.0 \
  "${SHARE_ARGS[@]}" \
  -display none \
  -chardev "stdio,id=char0,mux=on,logfile=${CONSOLE_LOG}" \
  -serial chardev:char0 \
  -mon chardev=char0,mode=readline \
  -drive "file=fat:cdroms:rw:./payload,id=cdrom0,format=raw" \
  -no-reboot \
  "${BOOT_ARGS[@]}" <&0
