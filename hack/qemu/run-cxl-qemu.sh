#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

###########################################################
#   Parse environment variables                           #
###########################################################

# Set common environment variables
WORKDIR="${WORKDIR:-$(realpath "$(dirname "$0")/../../")}"

# Set VM identity environment variables
VM_INDEX="${VM_INDEX:-1}"

# Set guest image environment variables
GUEST_IMAGE_PATH="${GUEST_IMAGE_PATH:-${WORKDIR}/target/qemu/image}"

# Set CXL plane environment variables (the shared CXL flat-memory medium).
#
# The plane is ONE host file partitioned into three non-overlapping regions:
#
#   [ VM1 system RAM ]  offset 0              size VM_RAM
#   [ VM2 system RAM ]  offset VM_RAM         size VM_RAM
#   [ shared region  ]  offset 2*VM_RAM       size CXL_SHARED   <- mapped by BOTH VMs
#
# Each VM's *entire* system RAM is carved from this plane (so every guest RAM
# byte physically lives in the CXL medium), while the third partition is exposed
# to both guests as a CXL Type-3 volatile device and is the zero-copy channel.
# This is the topology validated against qemu-system-x86_64 8.2.2 in which the
# in-guest `cxl create-region` completes (an anonymous-RAM + whole-plane device
# layout makes create-region hang under nested-virt KVM).
CXL_PLANE_NAME="${CXL_PLANE_NAME:-cxl_plane}"
CXL_PLANE_PATH="${CXL_PLANE_PATH:-${WORKDIR}/target/qemu/cxl/${CXL_PLANE_NAME}.raw}"
CXL_SHARED="${CXL_SHARED:-1G}"

# Set machine environment variables
VM_RAM="${VM_RAM:-2G}"
VM_SMP="${VM_SMP:-4}"
VM_ACCEL="${VM_ACCEL:-kvm}"

# Compute the plane layout (in bytes)
VM_RAM_B="$(numfmt --from=iec "${VM_RAM}")"
CXL_SHARED_B="$(numfmt --from=iec "${CXL_SHARED}")"
VM1_RAM_OFF=0
VM2_RAM_OFF="${VM_RAM_B}"
CXL_SHARED_OFF="$(( 2 * VM_RAM_B ))"
CXL_PLANE_SIZE_B="$(( 2 * VM_RAM_B + CXL_SHARED_B ))"
# The CXL fixed-memory-window must be >= the Type-3 device size.
CXL_FMW_B="${CXL_SHARED_B}"
# Generous hotplug ceiling so the machine reserves a device-memory address
# space; the CXL FMW lives in a separate window but `maxmem` must be present for
# the kernel to bring the region online.
VM_MAXMEM_G="$(( (CXL_PLANE_SIZE_B + (1 << 30) - 1) / (1 << 30) + 2 ))"

# Show common environment variables
echo '# Common environment variables'
echo "WORKDIR=${WORKDIR}  "
echo

# Show VM environment variables
echo '# VM environment variables'
echo "VM_INDEX=${VM_INDEX}  "
echo "VM_RAM=${VM_RAM}  "
echo "GUEST_IMAGE_PATH=${GUEST_IMAGE_PATH}  "
echo "CXL_PLANE_PATH=${CXL_PLANE_PATH}  "
echo "CXL_SHARED=${CXL_SHARED} (offset ${CXL_SHARED_OFF})  "
echo

###########################################################
#   Select per-VM parameters                              #
###########################################################

case "${VM_INDEX}" in
    1) VM_SSH_PORT="${VM_SSH_PORT:-2222}"; VM_MAC='52:54:00:00:c0:01'; VM_DISK_NAME='guest1.qcow2'; VM_RAM_OFF="${VM1_RAM_OFF}" ;;
    2) VM_SSH_PORT="${VM_SSH_PORT:-2223}"; VM_MAC='52:54:00:00:c0:02'; VM_DISK_NAME='guest2.qcow2'; VM_RAM_OFF="${VM2_RAM_OFF}" ;;
    *) echo "* ERROR: VM_INDEX must be 1 or 2." >&2; exit 1 ;;
esac

###########################################################
#   Validate inputs                                       #
###########################################################

# shellcheck disable=SC1091
if [ ! -f "${GUEST_IMAGE_PATH}/bundle.env" ]; then
    echo "* ERROR: No guest image bundle at ${GUEST_IMAGE_PATH}" >&2
    echo "* NOTE: Build it first:  sudo bash $(dirname "$0")/build-ubuntu-guest-image.sh" >&2
    exit 1
fi
. "${GUEST_IMAGE_PATH}/bundle.env"

GUEST_KERNEL="${GUEST_IMAGE_PATH}/${GUEST_KERNEL##*/}"
GUEST_INITRD="${GUEST_IMAGE_PATH}/${GUEST_INITRD##*/}"
GUEST_DISK="${GUEST_IMAGE_PATH}/${VM_DISK_NAME}"
for f in "${GUEST_KERNEL}" "${GUEST_INITRD}" "${GUEST_DISK}"; do
    [ -e "${f}" ] || { echo "* ERROR: missing bundle file: ${f}" >&2; exit 1; }
done

if [ ! -e "${CXL_PLANE_PATH}" ]; then
    echo "* ERROR: No CXL plane at ${CXL_PLANE_PATH}" >&2
    echo "* NOTE: Create it first:  CXL_PLANE_SIZE=$(numfmt --to=iec ${CXL_PLANE_SIZE_B}) bash $(dirname "$0")/create-cxl-plane.sh" >&2
    exit 1
fi
CXL_PLANE_CUR_B="$(stat -c %s "${CXL_PLANE_PATH}")"
if [ "${CXL_PLANE_CUR_B}" != "${CXL_PLANE_SIZE_B}" ]; then
    echo "* ERROR: CXL plane size (${CXL_PLANE_CUR_B}) != expected (${CXL_PLANE_SIZE_B})." >&2
    echo "* NOTE: The plane must be 2*VM_RAM + CXL_SHARED. Recreate it:" >&2
    echo "* NOTE:   rm -f ${CXL_PLANE_PATH} && CXL_PLANE_SIZE=$(numfmt --to=iec ${CXL_PLANE_SIZE_B}) bash $(dirname "$0")/create-cxl-plane.sh" >&2
    exit 1
fi

QEMU="${QEMU:-qemu-system-x86_64}"
command -v "${QEMU}" >/dev/null 2>&1 || { echo "* ERROR: ${QEMU} not found (need QEMU >= 8 with CXL)." >&2; exit 1; }

CONSOLE_LOG="${CONSOLE_LOG:-${WORKDIR}/target/qemu/vm${VM_INDEX}-console.log}"
mkdir -p "$(dirname "${CONSOLE_LOG}")"

###########################################################
#   Launch the CXL VM                                     #
###########################################################

# Both VMs use DIFFERENT RAM offsets (private, non-overlapping) but the SAME
# shared offset (genuinely shared bytes), so booting VM1 and VM2 against the
# same plane makes both guests' /dev/daxN.N alias the same physical pages.
echo "* Launching VM${VM_INDEX} (ssh 127.0.0.1:${VM_SSH_PORT}); console -> ${CONSOLE_LOG}"
echo "* plane=${CXL_PLANE_PATH} RAM@${VM_RAM_OFF}+${VM_RAM} shared@${CXL_SHARED_OFF}+${CXL_SHARED}"
exec "${QEMU}" \
    -machine "q35,cxl=on,memory-backend=ram0,accel=${VM_ACCEL}" \
    -cpu "${VM_CPU:-host}" \
    -smp "${VM_SMP}" \
    -m "${VM_RAM},slots=8,maxmem=${VM_MAXMEM_G}G" \
    -object "memory-backend-file,id=ram0,mem-path=${CXL_PLANE_PATH},offset=${VM_RAM_OFF},size=${VM_RAM},share=on" \
    -object "memory-backend-file,id=cxlmem,mem-path=${CXL_PLANE_PATH},offset=${CXL_SHARED_OFF},size=${CXL_SHARED},share=on" \
    -device pxb-cxl,id=cxl.0,bus=pcie.0,bus_nr=52 \
    -device cxl-rp,id=rp0,bus=cxl.0,chassis=0,port=0,slot=0 \
    -device cxl-type3,bus=rp0,volatile-memdev=cxlmem,id=cxl0 \
    -M "cxl-fmw.0.targets.0=cxl.0,cxl-fmw.0.size=${CXL_FMW_B}" \
    -kernel "${GUEST_KERNEL}" \
    -initrd "${GUEST_INITRD}" \
    -append "root=${ROOT_DEV} rw console=ttyS0,115200" \
    -drive "file=${GUEST_DISK},if=none,id=hd0,format=qcow2" \
    -device virtio-blk-pci,drive=hd0,bus=pcie.0 \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${VM_SSH_PORT}-:22" \
    -device virtio-net-pci,netdev=net0,mac="${VM_MAC}",bus=pcie.0 \
    -display none \
    -chardev "stdio,id=char0,mux=on,logfile=${CONSOLE_LOG}" \
    -serial chardev:char0 \
    -mon chardev=char0,mode=readline \
    -no-reboot <&0
