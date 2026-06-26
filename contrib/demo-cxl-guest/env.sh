#!/usr/bin/env bash
# env.sh — single source of truth for the virtual CXL flat-memory plane layout.
#
# The "plane" is ONE host file that emulates a flat CXL memory medium. It is
# partitioned into three non-overlapping regions:
#
#   [ VM1 system RAM ]  offset 0                       size $VM_RAM
#   [ VM2 system RAM ]  offset $VM_RAM                  size $VM_RAM
#   [ shared region  ]  offset 2*$VM_RAM                size $SHARED   <- mapped by BOTH VMs
#
# Each VM's *entire* system RAM is carved from this plane (so every guest RAM
# byte physically lives in the CXL medium). The third partition is exposed to
# both guests as a CXL Type-3 device and is the channel the user apps share.
#
# Override any of these by exporting them before sourcing this file.

set -u

# ---- sizes (human friendly; K/M/G) ------------------------------------------
: "${VM_RAM:=4G}"     # system RAM per VM (also the size of each VM's plane slice)
: "${SHARED:=1G}"     # size of the shared CXL region both VMs map
: "${PLANE:=/var/tmp/cxl_plane.raw}"   # path to the plane file (use a real fs, not tmpfs, for large sizes)

# ---- guest connectivity / disks (point these at YOUR CXL-capable image) ------
: "${VM1_DISK:=}"     # qcow2/raw boot disk for VM1 (required to actually boot)
: "${VM2_DISK:=}"     # qcow2/raw boot disk for VM2
: "${KERNEL:=../images/vmlinuz}"       # optional: external bzImage (use with INITRD if no bootloader on disk)
: "${INITRD:=}"       # optional: external initramfs
: "${APPEND:=console=ttyS0}"   # kernel cmdline when KERNEL is used
: "${VM1_SSH:=2222}"  # host port forwarded to VM1:22
: "${VM2_SSH:=2223}"  # host port forwarded to VM2:22
: "${SMP:=4}"         # vCPUs per VM
: "${ACCEL:=kvm}"     # kvm (needs /dev/kvm) or tcg (slow, no KVM needed)

# ---- derived byte values ----------------------------------------------------
to_bytes() { numfmt --from=iec "$1"; }

VM_RAM_B=$(to_bytes "$VM_RAM")
SHARED_B=$(to_bytes "$SHARED")

VM1_RAM_OFF=0
VM2_RAM_OFF=$VM_RAM_B
SHARED_OFF=$(( 2 * VM_RAM_B ))
PLANE_B=$(( 2 * VM_RAM_B + SHARED_B ))

# CXL fixed-memory-window size must be >= the Type-3 device size.
CFMW_B=$SHARED_B

print_layout() {
  cat <<EOF
CXL plane file : $PLANE
  total size   : $PLANE_B bytes ($(numfmt --to=iec $PLANE_B))
  VM1 RAM slice: offset $VM1_RAM_OFF  size $VM_RAM_B ($(numfmt --to=iec $VM_RAM_B))
  VM2 RAM slice: offset $VM2_RAM_OFF  size $VM_RAM_B ($(numfmt --to=iec $VM_RAM_B))
  shared region: offset $SHARED_OFF  size $SHARED_B ($(numfmt --to=iec $SHARED_B))  [shared by both VMs]
accel=$ACCEL  smp=$SMP  ssh: VM1=$VM1_SSH VM2=$VM2_SSH
EOF
}
