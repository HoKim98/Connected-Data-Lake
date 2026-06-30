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

# Set kernel package environment variables
# NOTE: The kernel packages are produced by `build-ubuntu-kernel.sh`.
LINUX_KERNEL_ARCH="${LINUX_KERNEL_ARCH:-$(dpkg --print-architecture)}"
LINUX_KERNEL_DEBS_PATH="${LINUX_KERNEL_DEBS_PATH:-${WORKDIR}/target/linux}"
LINUX_KERNEL_VERSION="${LINUX_KERNEL_VERSION:-}"

# Set guest image configuration environment variables [1/3]
GUEST_IMAGE_SUITE="${GUEST_IMAGE_SUITE:-noble}"
GUEST_IMAGE_MIRROR="${GUEST_IMAGE_MIRROR:-http://archive.ubuntu.com/ubuntu}"
GUEST_IMAGE_HOSTNAME="${GUEST_IMAGE_HOSTNAME:-cxlguest}"

# Set guest image configuration environment variables [2/3]
GUEST_IMAGE_PASSWORD="${GUEST_IMAGE_PASSWORD:-cxl}"
GUEST_IMAGE_SSH_PUBKEY="${GUEST_IMAGE_SSH_PUBKEY:-}"
GUEST_IMAGE_APP_PATH="${GUEST_IMAGE_APP_PATH:-${WORKDIR}/target/release}"

# Set guest image configuration environment variables [3/3]
GUEST_IMAGE_OUTPUT_PATH="${GUEST_IMAGE_OUTPUT_PATH:-${WORKDIR}/target/qemu/image}"
GUEST_IMAGE_SLACK_MB="${GUEST_IMAGE_SLACK_MB:-1536}"

# Show common environment variables
echo '# Common environment variables'
echo "WORKDIR=${WORKDIR}  "
echo

# Show kernel package environment variables
echo '# Kernel package environment variables'
echo "LINUX_KERNEL_ARCH=${LINUX_KERNEL_ARCH}  "
echo "LINUX_KERNEL_DEBS_PATH=${LINUX_KERNEL_DEBS_PATH}  "
echo "LINUX_KERNEL_VERSION=${LINUX_KERNEL_VERSION}  "
echo

# Show guest image configuration environment variables
echo '# Guest image configuration environment variables'
echo "GUEST_IMAGE_SUITE=${GUEST_IMAGE_SUITE}  "
echo "GUEST_IMAGE_MIRROR=${GUEST_IMAGE_MIRROR}  "
echo "GUEST_IMAGE_HOSTNAME=${GUEST_IMAGE_HOSTNAME}  "
echo "GUEST_IMAGE_APP_PATH=${GUEST_IMAGE_APP_PATH}  "
echo "GUEST_IMAGE_OUTPUT_PATH=${GUEST_IMAGE_OUTPUT_PATH}  "
echo "GUEST_IMAGE_SLACK_MB=${GUEST_IMAGE_SLACK_MB}  "
echo

###########################################################
#   Detect and Validate Host OS                           #
###########################################################

if ! cat /etc/os-release | grep -Posq '^ID_LIKE=debian$' ||
    ! which 'apt' >/dev/null 2>/dev/null ||
    ! which 'dpkg' >/dev/null 2>/dev/null; then
    echo "* ERROR: Unsupported host OS; an amd64 Debian/Ubuntu host is required." >&2
    exit 1
fi

# This builder bootstraps and chroots into a root filesystem, so it must run as
# root (it does NOT require KVM; only booting the result does).
if [ "x$(id -u)" != 'x0' ]; then
    echo "* ERROR: This script must be run as root (e.g. sudo bash $0)." >&2
    exit 1
fi

###########################################################
#   Install dependencies                                  #
###########################################################

# Install packages
sudo apt-get update
sudo apt-get install -y debootstrap e2fsprogs qemu-utils

###########################################################
#   Resolve the locally-compiled kernel packages          #
###########################################################

# Discover
if [ ! -d "${LINUX_KERNEL_DEBS_PATH}" ]; then
    echo "* ERROR: No such kernel package directory: ${LINUX_KERNEL_DEBS_PATH}" >&2
    echo "* NOTE: Build the kernel first:  bash $(dirname "$0")/build-ubuntu-kernel.sh" >&2
    exit 1
fi

# Derive the kernel version (e.g. 6.8.0-999-generic) from the image package.
if [ "x${LINUX_KERNEL_VERSION}" == 'x' ]; then
    LINUX_KERNEL_VERSION="$(
        ls -1 "${LINUX_KERNEL_DEBS_PATH}"/linux-image-unsigned-*-generic_*.deb 2>/dev/null |
            head -n1 | sed -E 's@.*/linux-image-unsigned-(.+-generic)_.*@\1@'
    )"
fi
if [ "x${LINUX_KERNEL_VERSION}" == 'x' ]; then
    echo "* ERROR: No linux-image-unsigned-*-generic_*.deb in ${LINUX_KERNEL_DEBS_PATH}" >&2
    echo "* NOTE: Build the kernel first:  bash $(dirname "$0")/build-ubuntu-kernel.sh" >&2
    exit 1
fi
echo "* Using locally-compiled kernel: ${LINUX_KERNEL_VERSION}"

###########################################################
#   Create a temporary build directory                    #
###########################################################

# Create a destination directory
DST_DIR="${GUEST_IMAGE_OUTPUT_PATH}"
mkdir -p "${DST_DIR}"

# Create a temporary build directory
mkdir -p "${WORKDIR}/target/qemu"
BUILD_DIR="$(mktemp -d "${WORKDIR}/target/qemu/gimg.XXXXXX")"
ROOTFS="${BUILD_DIR}/rootfs"
RAW="${BUILD_DIR}/base.raw"

# Unmount the chroot's bind mounts (called before imaging and at exit)
function _umount_chroot() {
    for mnt in 'dev/pts' 'dev' 'proc' 'sys'; do
        umount -l "${ROOTFS}/${mnt}" 2>/dev/null || true
    done
}

# Remove temporary build directory (and any chroot mounts) when the task ends
function _cleanup() {
    _umount_chroot
    if [ -d "${BUILD_DIR}" ]; then
        rm -rf "${BUILD_DIR}"
    fi
}
trap _cleanup EXIT

###########################################################
#   Bootstrap the root filesystem                         #
###########################################################

# A minimal Ubuntu base; the CXL/DAX userspace and the kernel are added below.
debootstrap --variant=minbase --arch="${LINUX_KERNEL_ARCH}" \
    --include='systemd-sysv,udev,dbus,iproute2,ca-certificates,kmod,pciutils,less,nano,sudo' \
    "${GUEST_IMAGE_SUITE}" "${ROOTFS}" "${GUEST_IMAGE_MIRROR}"

# Enable the `universe` component (cxl/daxctl live in universe).
cat >"${ROOTFS}/etc/apt/sources.list" <<EOF
deb ${GUEST_IMAGE_MIRROR} ${GUEST_IMAGE_SUITE} main universe
deb ${GUEST_IMAGE_MIRROR} ${GUEST_IMAGE_SUITE}-updates main universe
deb http://security.ubuntu.com/ubuntu ${GUEST_IMAGE_SUITE}-security main universe
EOF

###########################################################
#   Stage the kernel packages and the demo application    #
###########################################################

# Stage the locally-compiled kernel packages for in-chroot install.
mkdir -p "${ROOTFS}/tmp/debs"
cp "${LINUX_KERNEL_DEBS_PATH}"/linux-image-unsigned-"${LINUX_KERNEL_VERSION}"_*.deb "${ROOTFS}/tmp/debs/"
cp "${LINUX_KERNEL_DEBS_PATH}"/linux-modules-"${LINUX_KERNEL_VERSION}"_*.deb "${ROOTFS}/tmp/debs/"
cp "${LINUX_KERNEL_DEBS_PATH}"/linux-modules-extra-"${LINUX_KERNEL_VERSION}"_*.deb "${ROOTFS}/tmp/debs/" 2>/dev/null ||
    echo "* NOTE: no linux-modules-extra-${LINUX_KERNEL_VERSION} deb (CXL/DAX modules may live in the base modules package)"

# Bake the wasm-direct guest runner + guest module into the image, when present.
# (They can also be delivered at run time via a read-only 9p share.)
if [ -x "${GUEST_IMAGE_APP_PATH}/cxl-guest-runner" ] && [ -e "${GUEST_IMAGE_APP_PATH}/libdemo_cxl_guest.so" ]; then
    install -D -m 0755 "${GUEST_IMAGE_APP_PATH}/cxl-guest-runner" "${ROOTFS}/usr/local/bin/cxl-guest-runner"
    install -D -m 0644 "${GUEST_IMAGE_APP_PATH}/libdemo_cxl_guest.so" "${ROOTFS}/usr/local/lib/libdemo_cxl_guest.so"
    echo "* Baked demo app into /usr/local (runner + guest module)."
else
    echo "* NOTE: demo app not found under ${GUEST_IMAGE_APP_PATH}; the image will rely on the 9p share."
fi

# Bake a self-contained DAX provisioning helper that turns the emulated CXL
# Type-3 device into a /dev/daxN.N character device (create-region -> devdax).
# Run it as root in the guest before the demo. References:
#   https://docs.kernel.org/driver-api/cxl/index.html
install -d -m 0755 "${ROOTFS}/root"
cat >"${ROOTFS}/root/guest-setup.sh" <<'SETUP'
#!/usr/bin/env bash
# Provision the CXL Type-3 device as a devdax /dev/daxN.N (run as root).
set -euo pipefail
for m in cxl_acpi cxl_core cxl_port cxl_mem cxl_pci dax dax_cxl device_dax kmem; do
    modprobe "$m" 2>/dev/null || true
done
if ! cxl list -M 2>/dev/null | grep -q '"memdev"'; then
    echo "ERROR: no CXL memdev; guest kernel lacks CXL support." >&2
    exit 1
fi
MEMDEV="$(cxl list -M | awk -F'"' '/"memdev"/{print $4; exit}')"
DECODER="$(cxl list -D -d root 2>/dev/null | awk -F'"' '/"decoder"/{print $4; exit}')"
[ -n "${DECODER:-}" ] || { echo "ERROR: no root decoder." >&2; exit 1; }
cxl create-region -m -t ram -d "$DECODER" -w 1 -g 4096 "$MEMDEV" >/dev/null 2>&1 ||
    echo "NOTE: region may already exist; continuing." >&2
daxctl reconfigure-device --mode=devdax --force all >/dev/null 2>&1 || true
DAXDEV="$(daxctl list | awk -F'"' '/"chardev"/{print $4; exit}')"
[ -n "${DAXDEV:-}" ] || { echo "ERROR: no /dev/dax created." >&2; daxctl list >&2; exit 1; }
# The eDMA buffer pools (DMABuf::anonymous) are mmap'd with MAP_HUGETLB | mlock |
# MAP_POPULATE for real-DMA semantics (physically contiguous, pinned, prefaulted),
# so reserve a handful of 2 MiB huge pages for them to succeed.
echo "${CXL_NR_HUGEPAGES:-128}" >/proc/sys/vm/nr_hugepages 2>/dev/null || true
echo "READY: /dev/${DAXDEV}"
SETUP
chmod 0755 "${ROOTFS}/root/guest-setup.sh"

# Stage the authorized SSH key, when provided (enables key-based, password-less
# login under QEMU user-net forwarding).
if [ "x${GUEST_IMAGE_SSH_PUBKEY}" != 'x' ]; then
    install -d -m 0700 "${ROOTFS}/root/.ssh"
    echo "${GUEST_IMAGE_SSH_PUBKEY}" >"${ROOTFS}/root/.ssh/authorized_keys"
    chmod 0600 "${ROOTFS}/root/.ssh/authorized_keys"
fi

###########################################################
#   Configure the guest (chroot)                          #
###########################################################

# Bind the host kernel interfaces for the in-chroot package scripts.
mount --bind /dev "${ROOTFS}/dev"
mount --bind /dev/pts "${ROOTFS}/dev/pts" 2>/dev/null || true
mount -t proc proc "${ROOTFS}/proc"
mount -t sysfs sys "${ROOTFS}/sys"

# Provision inside the chroot: identity, CXL/DAX userspace, SSH, networking, the
# boot-critical module list, and finally the locally-compiled kernel + initramfs.
cat >"${ROOTFS}/tmp/setup.sh" <<CHROOT
set -e -o pipefail
export DEBIAN_FRONTEND=noninteractive

# Identity
echo '${GUEST_IMAGE_HOSTNAME}' > /etc/hostname
printf '127.0.0.1 localhost\n127.0.1.1 ${GUEST_IMAGE_HOSTNAME}\n' > /etc/hosts

# Userspace: initramfs tooling, CXL/DAX userspace (cxl/daxctl/ndctl), and SSH.
apt-get update -qq
apt-get install -y --no-install-recommends \
    initramfs-tools zstd linux-base \
    cxl daxctl ndctl \
    openssh-server systemd-resolved netbase

# Login accounts: 'root' and a sudo-capable 'user', both with the demo password.
echo 'root:${GUEST_IMAGE_PASSWORD}' | chpasswd
useradd -m -s /bin/bash -G sudo user
echo 'user:${GUEST_IMAGE_PASSWORD}' | chpasswd

# SSH: permit root + password auth, and run a persistent daemon. Ubuntu 24.04
# socket-activates ssh, which under QEMU user-net forwarding commonly yields
# 'kex_exchange_identification: Connection reset by peer'; run ssh.service instead.
mkdir -p /etc/ssh/sshd_config.d
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/10-cxl.conf
ssh-keygen -A
rm -f /etc/systemd/system/ssh.service.requires/ssh.socket
rmdir /etc/systemd/system/ssh.service.requires 2>/dev/null || true
systemctl disable ssh.socket 2>/dev/null || true
systemctl enable ssh.service
systemctl enable serial-getty@ttyS0.service

# Networking: DHCP on the virtio NIC (QEMU user-net hands out 10.0.2.15).
systemctl enable systemd-networkd systemd-resolved
mkdir -p /etc/systemd/network
cat > /etc/systemd/network/10-dhcp.network <<NET
[Match]
Type=ether
[Network]
DHCP=yes
NET

# Root filesystem is a whole-disk ext4 on /dev/vda (no partition table). The
# read-only 9p share (when launched with one) carries extra files at /opt/cxl.
mkdir -p /opt/cxl
printf 'LABEL=cxlroot / ext4 defaults 0 1\ncxlhost /opt/cxl 9p trans=virtio,version=9p2000.L,ro,nofail,x-systemd.device-timeout=3 0 0\n' > /etc/fstab

# Auto-load the CXL/DAX stack + 9p transport at boot.
printf 'cxl_acpi\ncxl_pci\ncxl_mem\ncxl_port\ncxl_core\ndax\ndax_cxl\ndevice_dax\nkmem\n9pnet_virtio\n9p\n' \
    > /etc/modules-load.d/cxl.conf

# Force the boot-critical drivers into the initramfs so the result never depends
# on the build host's hardware (virtio_blk + ext4 for the /dev/vda root).
printf 'virtio_pci\nvirtio_blk\nvirtio_net\nvirtio_scsi\next4\n' >> /etc/initramfs-tools/modules

# Install the locally-compiled custom kernel (image + modules [+ extra]); its
# postinst builds an initramfs able to mount the ext4 root on /dev/vda.
dpkg -i /tmp/debs/*.deb || apt-get install -f -y --no-install-recommends

# Belt-and-suspenders: refresh module dependency data + the initramfs so the
# forced boot modules are actually included.
depmod '${LINUX_KERNEL_VERSION}'
update-initramfs -u -k '${LINUX_KERNEL_VERSION}' 2>/dev/null || update-initramfs -c -k '${LINUX_KERNEL_VERSION}'

# Slim down
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/*.deb /tmp/debs
CHROOT
chroot "${ROOTFS}" /bin/bash /tmp/setup.sh
rm -f "${ROOTFS}/tmp/setup.sh"

###########################################################
#   Extract the kernel + initrd                           #
###########################################################

cp "${ROOTFS}/boot/vmlinuz-${LINUX_KERNEL_VERSION}" "${DST_DIR}/vmlinuz"
cp "${ROOTFS}/boot/initrd.img-${LINUX_KERNEL_VERSION}" "${DST_DIR}/initrd.img"

# Release the chroot bind mounts before imaging the filesystem (keep ROOTFS;
# the temporary build directory is removed by the EXIT trap once imaging is done).
_umount_chroot

###########################################################
#   Build the disk images                                 #
###########################################################

# Whole-disk ext4 (no partition table); `-d` populates it directly (no loop/udev).
USED_MB="$(du -sm "${ROOTFS}" | awk '{print $1}')"
SIZE_MB="$(( USED_MB + GUEST_IMAGE_SLACK_MB ))"
echo "* rootfs ${USED_MB} MiB -> image ${SIZE_MB} MiB"
rm -f "${RAW}"
truncate -s "${SIZE_MB}M" "${RAW}"
mkfs.ext4 -q -L cxlroot -d "${ROOTFS}" "${RAW}"

# Two independent, self-contained qcow2 disks (one per VM) — the paths the
# launcher expects. Independent copies, so neither disk needs a backing file.
qemu-img convert -O qcow2 -c "${RAW}" "${DST_DIR}/guest1.qcow2"
qemu-img convert -O qcow2 -c "${RAW}" "${DST_DIR}/guest2.qcow2"
rm -f "${RAW}"

###########################################################
#   Write the bundle manifest                             #
###########################################################

# Consumed by the launcher (direct-kernel boot: -kernel/-initrd root=/dev/vda).
cat >"${DST_DIR}/bundle.env" <<ENV
# sourced by lib-launch.sh — built guest image bundle.
# Paths are file names resolved against the bundle directory (IMAGE_DIR) by the
# launcher, so the whole image/ folder can be moved or copied anywhere.
# Root filesystem is whole-disk ext4 on /dev/vda; booted via QEMU direct-kernel
# boot (no in-image bootloader), so the kernel + initrd are kept alongside.
GUEST_KERNEL="vmlinuz"
GUEST_INITRD="initrd.img"
GUEST_DISK1="guest1.qcow2"
GUEST_DISK2="guest2.qcow2"
ROOT_DEV="/dev/vda"
GUEST_LOGIN="root / ${GUEST_IMAGE_PASSWORD}  (also user / ${GUEST_IMAGE_PASSWORD})"
ENV

# Remove the now-imaged rootfs (the temporary build dir is cleaned on EXIT too).
rm -rf "${ROOTFS}"

echo '* Build completed!'
echo "* Bundle: ${DST_DIR}  (kernel ${LINUX_KERNEL_VERSION})"
ls -lh "${DST_DIR}"
