#!/usr/bin/env bash
# build-guest-image.sh — build a bootable CXL-capable guest image bundle from the
# Ubuntu archive PLUS a locally-compiled custom kernel (.deb files produced by
# build-ubuntu-kernel.sh). No prebuilt cloud image is used.
#
# Output bundle (default: ../images/) consumed automatically by run-vm1.sh/run-vm2.sh:
#   vmlinuz        : the locally-compiled custom kernel (CXL/DAX enabled)
#   initrd.img     : matching initramfs (virtio_blk + ext4 built in)
#   base.qcow2     : whole-disk ext4 root filesystem (Ubuntu minbase + cxl/daxctl + app)
#   bundle.env     : exports the above for the launcher (direct-kernel boot)
#
# The image is booted by QEMU with `-kernel/-initrd -append root=/dev/vda`, so no
# bootloader or partition table is required. Each VM gets its own qcow2 overlay
# at launch, so the two guests never share a writable root.
#
# Kernel source: this builder installs the compiled kernel packages
#   linux-image-unsigned-<KVER> + linux-modules-<KVER> + linux-modules-extra-<KVER>
# from $DEBS into the rootfs. Those packages carry the CXL/DAX drivers
# (cxl_core/cxl_acpi/cxl_mem/cxl_pci/cxl_port + dax_cxl/device_dax/kmem).
# Sources: kernel CXL docs https://docs.kernel.org/driver-api/cxl/index.html ;
# QEMU CXL guide https://www.qemu.org/docs/master/system/devices/cxl.html
#
# NOTE: this builder must run as root on an amd64 Debian/Ubuntu host with
# debootstrap, parted, rsync, qemu-img and loop devices available, and with the
# compiled kernel .deb files present in $DEBS. It does NOT require KVM. Booting the
# produced image does require a CXL-capable QEMU + KVM host (this build environment
# has neither, so the boot itself is not exercised here — only the construction is).

set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "run as root" >&2; exit 1; fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

SUITE="${SUITE:-noble}"
MIRROR="${MIRROR:-http://archive.ubuntu.com/ubuntu}"
DEBS="${DEBS:-$ROOT/kernel-debs}"      # dir holding the compiled linux-*.deb (build-ubuntu-kernel.sh output)
KVER="${KVER:-}"                       # taken from the compiled image package below; override only if needed
OUT="${OUT:-$ROOT/images}"
WORK="${WORK:-/tmp/cxl-guest-build}"
ROOTFS="$WORK/rootfs"
RAW="$WORK/base.raw"
GUEST_PW="${GUEST_PW:-cxl}"            # root password for console/SSH login
IMG_SLACK_MB="${IMG_SLACK_MB:-1536}"   # free space to add on top of the rootfs

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing host tool: $1" >&2; exit 1; }; }
for t in debootstrap parted mkfs.ext4 rsync qemu-img losetup chroot; do need "$t"; done

# the locally-compiled kernel packages must be present, and KVER is derived from them
[[ -d "$DEBS" ]] || { echo "compiled-deb dir not found: $DEBS  (set DEBS=/path/to/build-ubuntu-kernel.sh output)" >&2; exit 1; }
if [[ -z "$KVER" ]]; then
  KVER="$(ls -1 "$DEBS"/linux-image-unsigned-*-generic_*.deb 2>/dev/null | head -n1 \
          | sed -E 's@.*/linux-image-unsigned-(.+-generic)_.*@\1@' || true)"
fi
[[ -n "$KVER" ]] || { echo "could not determine kernel version from $DEBS (no linux-image-unsigned-*-generic_*.deb)" >&2; exit 1; }
ls "$DEBS"/linux-image-unsigned-"$KVER"_*.deb >/dev/null 2>&1 || { echo "no linux-image-unsigned-$KVER deb in $DEBS" >&2; exit 1; }
echo "using locally-compiled kernel: $KVER  (from $DEBS)"

# NOTE: the application binary (cxl-ipc) is deliberately NOT baked into the image.
# The image is a generic CXL-capable OS; the app is built on the host and provided
# to the guest at run time via a read-only 9p share (see lib-launch.sh), so changing
# the app never requires rebuilding this image.

echo "==[1/6] clean work dir =="
rm -rf "$WORK"; mkdir -p "$WORK" "$OUT"

echo "==[2/6] debootstrap $SUITE (minbase) =="
debootstrap --variant=minbase --arch=amd64 \
  --include=systemd-sysv,udev,dbus,iproute2,ca-certificates,kmod,pciutils,less,nano,sudo \
  "$SUITE" "$ROOTFS" "$MIRROR"

echo "==[3/6] configure inside chroot =="
# sources with universe (cxl/daxctl live in universe)
cat > "$ROOTFS/etc/apt/sources.list" <<EOF
deb $MIRROR $SUITE main universe
deb $MIRROR ${SUITE}-updates main universe
deb http://security.ubuntu.com/ubuntu ${SUITE}-security main universe
EOF

# Provisioning script only (no application binary). The app arrives at run time
# via the read-only 9p share mounted at /opt/cxl.
install -m 0755 "$HERE/guest-setup.sh" "$ROOTFS/root/guest-setup.sh"

# stage the locally-compiled kernel packages for in-chroot install (image + modules [+ extra]).
mkdir -p "$ROOTFS/tmp/debs"
cp "$DEBS"/linux-image-unsigned-"$KVER"_*.deb "$ROOTFS/tmp/debs/"
cp "$DEBS"/linux-modules-"$KVER"_*.deb         "$ROOTFS/tmp/debs/"
cp "$DEBS"/linux-modules-extra-"$KVER"_*.deb   "$ROOTFS/tmp/debs/" 2>/dev/null || \
  echo "  note: no linux-modules-extra-$KVER deb (CXL/DAX modules may be in the base modules package)"

mount --bind /dev  "$ROOTFS/dev"
mount --bind /dev/pts "$ROOTFS/dev/pts" 2>/dev/null || true
mount -t proc proc "$ROOTFS/proc"
mount -t sysfs sys  "$ROOTFS/sys"
cleanup_chroot() {
  umount -l "$ROOTFS/dev/pts" 2>/dev/null || true
  umount -l "$ROOTFS/dev"  2>/dev/null || true
  umount -l "$ROOTFS/proc" 2>/dev/null || true
  umount -l "$ROOTFS/sys"  2>/dev/null || true
}
trap cleanup_chroot EXIT

cat > "$ROOTFS/tmp/setup.sh" <<CHROOT
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo cxlguest > /etc/hostname
printf '127.0.0.1 localhost\n127.0.1.1 cxlguest\n' > /etc/hosts

apt-get update -qq
# initramfs tooling + kernel runtime dep + CXL/DAX userspace + ssh (NO kernel from the archive)
apt-get install -y --no-install-recommends \
  initramfs-tools zstd linux-base \
  cxl daxctl ndctl \
  openssh-server systemd-resolved netbase

# login accounts: root and a sudo-capable 'user', both password ${GUEST_PW}
echo "root:${GUEST_PW}" | chpasswd
useradd -m -s /bin/bash -G sudo user
echo "user:${GUEST_PW}" | chpasswd
mkdir -p /etc/ssh/sshd_config.d
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/10-cxl.conf

# Ubuntu 24.04 defaults ssh to SOCKET ACTIVATION (ssh.socket), which under QEMU
# user-net port forwarding commonly yields "kex_exchange_identification:
# Connection reset by peer". Run a persistent daemon instead. noble's ssh.service
# is wired to Requires=ssh.socket (via a .requires symlink); drop that link so the
# daemon runs standalone, then disable the socket and enable the service.
ssh-keygen -A
rm -f /etc/systemd/system/ssh.service.requires/ssh.socket
rmdir /etc/systemd/system/ssh.service.requires 2>/dev/null || true
systemctl disable ssh.socket 2>/dev/null || true
systemctl enable ssh.service
systemctl enable serial-getty@ttyS0.service

# DHCP on the virtio NIC via systemd-networkd (QEMU user-net hands out 10.0.2.15).
# Match by link type (not just en*) so the address is obtained regardless of the
# predictable interface name.
systemctl enable systemd-networkd systemd-resolved
mkdir -p /etc/systemd/network
cat > /etc/systemd/network/10-dhcp.network <<NET
[Match]
Type=ether
[Network]
DHCP=yes
NET

# root filesystem is a whole-disk ext4 on /dev/vda (no partition table).
# /opt/cxl is a read-only 9p share from the host carrying the application binary;
# nofail so the guest still boots when launched without the share.
mkdir -p /opt/cxl
printf 'LABEL=cxlroot / ext4 defaults 0 1\ncxlhost /opt/cxl 9p trans=virtio,version=9p2000.L,ro,nofail,x-systemd.device-timeout=3 0 0\n' > /etc/fstab

# load CXL/DAX modules + 9p transport at boot
printf 'cxl_acpi\ncxl_pci\ncxl_mem\ncxl_port\ncxl_core\ndax\ndax_cxl\ndevice_dax\nkmem\n9pnet_virtio\n9p\n' \
  > /etc/modules-load.d/cxl.conf

# force the boot-critical drivers into the initramfs so the result never depends on
# the host having the matching hardware at build time (virtio_blk + ext4 for /dev/vda root).
printf 'virtio_pci\nvirtio_blk\nvirtio_net\nvirtio_scsi\next4\n' >> /etc/initramfs-tools/modules

# install the locally-compiled custom kernel (.deb): image + modules + modules-extra.
# initramfs-tools and the virtio/ext4 module list above are already in place, so the
# image postinst builds an initramfs able to mount the ext4 root on /dev/vda.
dpkg -i /tmp/debs/*.deb || apt-get install -f -y --no-install-recommends

# belt-and-suspenders: make sure module dependency data + initramfs reflect the
# forced boot modules (otherwise initramfs-tools can silently copy no modules).
depmod ${KVER}
update-initramfs -u -k ${KVER} 2>/dev/null || update-initramfs -c -k ${KVER}

apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/*.deb /tmp/debs
CHROOT
chroot "$ROOTFS" /bin/bash /tmp/setup.sh
rm -f "$ROOTFS/tmp/setup.sh"

echo "==[4/6] extract kernel + initrd =="
cp "$ROOTFS/boot/vmlinuz-${KVER}"     "$OUT/vmlinuz"
cp "$ROOTFS/boot/initrd.img-${KVER}"  "$OUT/initrd.img"

cleanup_chroot; trap - EXIT

echo "==[5/6] build whole-disk ext4 image =="
USED_MB=$(du -sm "$ROOTFS" | awk '{print $1}')
SIZE_MB=$(( USED_MB + IMG_SLACK_MB ))
echo "rootfs ${USED_MB} MiB -> image ${SIZE_MB} MiB"
rm -f "$RAW"; truncate -s "${SIZE_MB}M" "$RAW"
mkfs.ext4 -q -L cxlroot -d "$ROOTFS" "$RAW"   # -d populates fs directly, no loop/udev needed

echo "==[6/6] convert to per-VM qcow2 disks (guest1.qcow2, guest2.qcow2) =="
# Two independent, self-contained disks — exactly the paths the launcher expects.
# (Independent copies, not overlays, so neither disk depends on a backing file.)
qemu-img convert -O qcow2 -c "$RAW" "$OUT/guest1.qcow2"
qemu-img convert -O qcow2 -c "$RAW" "$OUT/guest2.qcow2"
rm -f "$RAW"

cat > "$OUT/bundle.env" <<ENV
# sourced by lib-launch.sh — built guest image bundle.
# Paths are file names resolved against the bundle directory (IMAGE_DIR) by the
# launcher, so the whole images/ folder can be moved or copied anywhere.
# Root filesystem is whole-disk ext4 on /dev/vda; booted via QEMU direct-kernel
# boot (no in-image bootloader), so the kernel + initrd are kept alongside.
GUEST_KERNEL="vmlinuz"
GUEST_INITRD="initrd.img"
GUEST_DISK1="guest1.qcow2"
GUEST_DISK2="guest2.qcow2"
ROOT_DEV="/dev/vda"
GUEST_LOGIN="root / ${GUEST_PW}  (also user / ${GUEST_PW})"
ENV

echo
echo "DONE. bundle in: $OUT  (kernel $KVER)"
ls -lh "$OUT"
echo
echo "qemu-img info guest1.qcow2:"; qemu-img info "$OUT/guest1.qcow2" | sed 's/^/  /'
echo
echo "Boot it (on a CXL-capable KVM host):  ./run-vm1.sh   and   ./run-vm2.sh"
echo "Guest login: root / ${GUEST_PW}"
