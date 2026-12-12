#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

CDL_ROOT=
CDL_PORT=22260
CDL_OS=ubuntu
CDL_DISPLAY=1
CDL_HTTP_PORT=0
CDL_VPN_BIND=${CDL_VM_VPN_BIND:-}
CDL_VPN_HOST_PORT=${CDL_VM_VPN_HOST_PORT:-}
CDL_VPN_GUEST_PORT=${CDL_VM_VPN_GUEST_PORT:-}
CDL_ARCH=$(uname -m)
CDL_LAN="socket,id=lan,mcast=239.192.77.1:47700,localaddr=127.0.0.1"
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || fail "Missing value: $1"
    case "$1" in
        --root) CDL_ROOT=$2 ;;
        --ssh-port) CDL_PORT=$2 ;;
        --os) CDL_OS=$2 ;;
        --display) CDL_DISPLAY=$2 ;;
        --http-port) CDL_HTTP_PORT=$2 ;;
        --vpn-bind) CDL_VPN_BIND=$2 ;;
        --vpn-host-port) CDL_VPN_HOST_PORT=$2 ;;
        --vpn-guest-port) CDL_VPN_GUEST_PORT=$2 ;;
        --arch) CDL_ARCH=$2 ;;
        *) fail "Unknown argument: $1" ;;
    esac
    shift 2
done
if [ -z "$CDL_VPN_BIND$CDL_VPN_HOST_PORT$CDL_VPN_GUEST_PORT" ] &&
    [ -n "$CDL_ROOT" ] && [ -f "$CDL_ROOT/vpn-forward.tsv" ]; then
    read -r CDL_VPN_BIND CDL_VPN_HOST_PORT CDL_VPN_GUEST_PORT < "$CDL_ROOT/vpn-forward.tsv" ||
        fail 'Read the VPN bind address, host port, and guest port from vpn-forward.tsv.'
fi
CDL_VPN_FORWARD=
if [ -n "$CDL_VPN_BIND$CDL_VPN_HOST_PORT$CDL_VPN_GUEST_PORT" ]; then
    case "$CDL_VPN_BIND" in ''|*[!0-9.]*) fail 'Supply the host IPv4 address for the VPN UDP forward.' ;; esac
    for port in "$CDL_VPN_HOST_PORT" "$CDL_VPN_GUEST_PORT"; do
        case "$port" in ''|*[!0-9]*) fail 'Invalid VPN UDP port.' ;; esac
        [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || fail 'Invalid VPN UDP port.'
    done
    CDL_VPN_FORWARD=",hostfwd=udp:$CDL_VPN_BIND:$CDL_VPN_HOST_PORT-:$CDL_VPN_GUEST_PORT"
fi
[ "$CDL_OS" = ubuntu ] || {
    [ -d "$CDL_ROOT" ] || fail 'Supply the native guest image directory.'
    CDL_ROOT=$(CDPATH= cd -- "$CDL_ROOT" && pwd -P)
    case "$CDL_DISPLAY" in ''|*[!0-9]*) fail 'Invalid display number.' ;; esac
    case "$CDL_PORT" in ''|*[!0-9]*) fail 'Invalid SSH port.' ;; esac
    [ "$CDL_PORT" -ge 1024 ] && [ "$CDL_PORT" -le 65535 ] || fail 'Invalid SSH port.'
    [ ! -e "$CDL_ROOT/qemu.pid" ] || fail 'This guest already has a process.'
    [ -r /dev/kvm ] && [ -w /dev/kvm ] || fail 'KVM access is required.'
    [ -s "$CDL_ROOT/uuid" ] || cat /proc/sys/kernel/random/uuid > "$CDL_ROOT/uuid"
    CDL_UUID=$(cat "$CDL_ROOT/uuid")
    CDL_MAC=$(printf '%s' "$CDL_UUID" | tr -d '-' | cut -c 1-8 | sed 's/../:&/g')
    [ -e "$CDL_ROOT/guest.qcow2" ] || qemu-img create -f qcow2 "$CDL_ROOT/guest.qcow2" 96G
    # 교시: "운영체제의 경우, x86_64, aarch64(Mac M1+ 포함) 의 두 주요 아키텍처를 반드시 지원한다."
    case "$CDL_OS:$CDL_ARCH" in
        *:x86_64) CDL_QEMU=qemu-system-x86_64; CDL_MACHINE=q35,accel=kvm; CDL_SMP=4; CDL_DISK=ide-hd,bus=sata.0 ;;
        windows:aarch64) CDL_QEMU=qemu-system-aarch64; CDL_MACHINE=virt,gic-version=3; CDL_SMP=8; CDL_DISK=nvme,serial=data-pond ;;
        *) fail 'Use x86_64, or aarch64 for Windows.' ;;
    esac
    set -- -name "data-pond-$CDL_OS" -uuid "$CDL_UUID" -machine "$CDL_MACHINE" -smp "$CDL_SMP" -m 8192 \
        -device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0 -device usb-tablet,bus=xhci.0 \
        -drive "if=pflash,format=raw,readonly=on,file=$CDL_ROOT/OVMF_CODE.fd" \
        -drive "if=pflash,format=raw,file=$CDL_ROOT/OVMF_VARS.fd" \
        -device ich9-ahci,id=sata \
        -drive "id=system,if=none,file=$CDL_ROOT/guest.qcow2,format=qcow2" \
        -device "$CDL_DISK,drive=system" \
        -netdev "user,id=network,hostfwd=tcp:127.0.0.1:$CDL_PORT-:22,hostfwd=tcp:10.38.36.88:$CDL_PORT-:22$CDL_VPN_FORWARD" \
        -netdev "$CDL_LAN" \
        -vnc "10.38.36.88:$CDL_DISPLAY,password=on,websocket=$((6080 + CDL_DISPLAY))" \
        -display none -serial "file:$CDL_ROOT/serial.log" -monitor none \
        -qmp "unix:$CDL_ROOT/monitor,server=on,wait=off" \
        -daemonize -pidfile "$CDL_ROOT/qemu.pid"
    case "$CDL_OS:$CDL_ARCH" in
        windows:aarch64)
            mkdir -p "$CDL_ROOT/tpm"
            CDL_TPM_ROOT=$(CDPATH= cd -- "$CDL_ROOT/tpm" && pwd -P)
            swtpm socket --tpm2 --tpmstate "dir=$CDL_ROOT/tpm" \
                --ctrl "type=unixio,path=$CDL_TPM_ROOT/socket" \
                --daemon --pid "file=$CDL_TPM_ROOT/pid"
            set -- "$@" -accel tcg,thread=multi,tb-size=1024 -cpu neoverse-n1 \
                -device "virtio-net-pci,netdev=network,mac=52:54$CDL_MAC" \
                -device "virtio-net-pci,netdev=lan,mac=52:55$CDL_MAC" \
                -chardev "socket,id=chrtpm,path=$CDL_TPM_ROOT/socket" \
                -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis-device,tpmdev=tpm0 \
                -drive "id=installer,if=none,file=$CDL_ROOT/installer.iso,media=cdrom,readonly=on" \
                -device usb-storage,bus=xhci.0,drive=installer,bootindex=0 \
                -drive "id=seed,if=none,file=$CDL_ROOT/seed.iso,media=cdrom,readonly=on" \
                -device usb-storage,bus=xhci.0,drive=seed -device ramfb
            ;;
        windows:*)
            mkdir -p "$CDL_ROOT/tpm"
            CDL_TPM_ROOT=$(CDPATH= cd -- "$CDL_ROOT/tpm" && pwd -P)
            swtpm socket --tpm2 --tpmstate "dir=$CDL_ROOT/tpm" \
                --ctrl "type=unixio,path=$CDL_TPM_ROOT/socket" \
                --daemon --pid "file=$CDL_TPM_ROOT/pid"
            set -- "$@" -cpu host -machine smm=on -device "e1000e,netdev=network,mac=52:54$CDL_MAC" \
                -device "e1000e,netdev=lan,mac=52:55$CDL_MAC" \
                -global driver=cfi.pflash01,property=secure,value=on \
                -chardev "socket,id=chrtpm,path=$CDL_TPM_ROOT/socket" \
                -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
                -drive "file=$CDL_ROOT/installer.iso,media=cdrom,readonly=on" \
                -drive "file=$CDL_ROOT/seed.iso,media=cdrom,readonly=on" \
                -boot order=d -device VGA
            ;;
        macos:*)
            set -- "$@" \
                -cpu Skylake-Client,-hle,-rtm,kvm=on,vendor=GenuineIntel,+invtsc,vmware-cpuid-freq=on,+ssse3,+sse4.2,+popcnt,+avx,+aes,+xsave,+xsaveopt \
                -smp 4,cores=2,sockets=1,threads=2 \
                -device 'isa-applesmc,osk=ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc' \
                -smbios type=2 -device "virtio-net-pci,netdev=network,mac=52:54$CDL_MAC" \
                -device "virtio-net-pci,netdev=lan,mac=52:55$CDL_MAC" \
                -audiodev none,id=audio -device ich9-intel-hda -device hda-duplex,audiodev=audio \
                -drive "id=boot,if=none,snapshot=on,format=qcow2,file=$CDL_ROOT/OpenCore.qcow2" \
                -device ide-hd,bus=sata.2,drive=boot \
                -drive "id=installer,if=none,file=$CDL_ROOT/BaseSystem.img,format=raw" \
                -device ide-hd,bus=sata.3,drive=installer -device vmware-svga
            ;;
        *) fail 'Use ubuntu, windows, or macos.' ;;
    esac
    "$CDL_QEMU" "$@"
    printf 'Started %s VM on SSH port %s and display %s.\n' "$CDL_OS" "$CDL_PORT" "$CDL_DISPLAY"
    exit 0
}
[ -d "$CDL_ROOT" ] || fail 'Supply the directory containing the Ubuntu cloud image base.img.'
CDL_ROOT=$(CDPATH= cd -- "$CDL_ROOT" && pwd -P)
[ -r "$CDL_ROOT/base.img" ] || fail 'The Ubuntu cloud image is required.'
[ ! -e "$CDL_ROOT/qemu.pid" ] || fail 'This guest already has a process.'
case "$CDL_PORT" in ''|*[!0-9]*) fail 'Invalid SSH port.' ;; esac
[ "$CDL_PORT" -ge 1024 ] && [ "$CDL_PORT" -le 65535 ] || fail 'Invalid SSH port.'
[ -r /dev/kvm ] && [ -w /dev/kvm ] || fail 'KVM access is required.'
# 교시: "운영체제의 경우, x86_64, aarch64(Mac M1+ 포함) 의 두 주요 아키텍처를 반드시 지원한다."
CDL_ACCEL=kvm
CDL_CPU=host
[ "$CDL_ARCH" = "$(uname -m)" ] || { CDL_ACCEL=tcg; CDL_CPU=neoverse-n1; }
case "$CDL_ARCH" in
    x86_64) CDL_QEMU=qemu-system-x86_64 ;;
    aarch64) CDL_QEMU=qemu-system-aarch64 ;;
    *) fail 'Use an x86_64 or aarch64 VM host.' ;;
esac
for CDL_TOOL in "$CDL_QEMU" qemu-img genisoimage ssh-keygen; do
    command -v "$CDL_TOOL" >/dev/null 2>&1 || fail "Missing VM tool: $CDL_TOOL"
done

[ -e "$CDL_ROOT/guest.qcow2" ] || {
ssh-keygen -q -t ed25519 -N '' -C data-pond-vm -f "$CDL_ROOT/identity"
CDL_PUBLIC_KEY=$(cat "$CDL_ROOT/identity.pub")
cat > "$CDL_ROOT/user-data" <<EOF
#cloud-config
users:
  - name: controller
    groups: [sudo]
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    shell: /bin/sh
    lock_passwd: true
    ssh_authorized_keys:
      - $CDL_PUBLIC_KEY
ssh_pwauth: false
disable_root: true
package_update: false
package_upgrade: false
EOF
cat > "$CDL_ROOT/meta-data" <<EOF
instance-id: data-pond-ubuntu-$CDL_PORT
local-hostname: data-pond-ubuntu
EOF
cat > "$CDL_ROOT/network-config" <<EOF
version: 2
ethernets:
  primary:
    match:
      name: "e*"
    dhcp4: true
EOF
genisoimage -quiet -output "$CDL_ROOT/seed.iso" -volid cidata -joliet -rock \
    "$CDL_ROOT/user-data" "$CDL_ROOT/meta-data" "$CDL_ROOT/network-config"
qemu-img create -f qcow2 -F qcow2 -b "$CDL_ROOT/base.img" "$CDL_ROOT/guest.qcow2" 32G
}
case "$CDL_QEMU" in
    qemu-system-x86_64) set -- -machine "q35,accel=$CDL_ACCEL" ;;
    qemu-system-aarch64)
        [ -e "$CDL_ROOT/OVMF_VARS.fd" ] || cp /usr/share/AAVMF/AAVMF_VARS.fd "$CDL_ROOT/OVMF_VARS.fd"
        # 교시: "두 가상머신 간 상호작용, 즉 가상 데스크톱과 가상사설망 연결,
        # 파일 교환 등이 가능한지 확인한다."
        # The virt machine carries a GPU for the display manager seat, the
        # way q35 carries its VGA.
        set -- -machine "virt,accel=$CDL_ACCEL,gic-version=3" \
            -drive if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.fd \
            -drive "if=pflash,format=raw,file=$CDL_ROOT/OVMF_VARS.fd" \
            -device virtio-gpu-pci
        ;;
    *) fail 'Use an x86_64 or aarch64 VM host.' ;;
esac
CDL_NETWORK="user,id=network,hostfwd=tcp:127.0.0.1:$CDL_PORT-:22$CDL_VPN_FORWARD"
if [ "$CDL_HTTP_PORT" != 0 ]; then
    case "$CDL_HTTP_PORT" in ''|*[!0-9]*) fail 'Invalid HTTP port.' ;; esac
    [ "$CDL_HTTP_PORT" -ge 1024 ] && [ "$CDL_HTTP_PORT" -le 65535 ] || fail 'Invalid HTTP port.'
    CDL_NETWORK="$CDL_NETWORK,hostfwd=tcp:127.0.0.1:$CDL_HTTP_PORT-:17832"
fi
# 교시: "데몬셋 배포 환경에서는 비어있는 디스크에 대한 NVMe-over-WebSocket
# 검증을 수행해야 한다"
# The VM carries one empty NVMe disk of 1 GiB, a whole namespace of a PCIe
# controller with zero partitions and a fixed UUID, the identity a disk of a
# DaemonSet node carries from its firmware, which the block drive of the
# controller reaches at the same resource across starts, on slot 0x10 of the
# bus so every other device keeps its slot and each interface its name. The
# disk opens its host file with cache=none,aio=native (O_DIRECT), so every
# read of the VM reaches the host disk itself, as on a DaemonSet node; the
# system disk opens its host file the same way, so each fsync of the FS
# rows reaches the host disk itself.
# The name takes debug-threads=on, so each vCPU thread on the host carries
# CPU <n>/KVM in its comm and a ground reads the host core of each vCPU.
[ -e "$CDL_ROOT/empty-nvme.img" ] || truncate -s 1G "$CDL_ROOT/empty-nvme.img"
"$CDL_QEMU" -name data-pond-ubuntu,debug-threads=on "$@" \
    -cpu "$CDL_CPU" -smp 4 -m 4096 \
    -drive "file=$CDL_ROOT/guest.qcow2,format=qcow2,if=virtio,cache=none,aio=native" \
    -drive "file=$CDL_ROOT/seed.iso,format=raw,if=virtio,readonly=on" \
    -drive "file=$CDL_ROOT/empty-nvme.img,format=raw,if=none,id=empty,cache=none,aio=native" \
    -device nvme,id=nvme-empty,serial=cdl-empty,addr=0x10 \
    -device nvme-ns,bus=nvme-empty,drive=empty,nsid=1,uuid=7c3d5e2a-91b4-4f60-8a1e-2b9d4c6f0e15 \
    -netdev "$CDL_NETWORK" \
    -device virtio-net-pci,netdev=network \
    -netdev "$CDL_LAN" \
    -device "virtio-net-pci,netdev=lan,mac=$(printf '52:55:00:00:%02x:%02x' $((CDL_PORT / 256)) $((CDL_PORT % 256)))" \
    -object rng-random,filename=/dev/urandom,id=random \
    -device virtio-rng-pci,rng=random \
    -display none -serial "file:$CDL_ROOT/serial.log" -monitor none \
    -qmp "unix:$CDL_ROOT/monitor,server=on,wait=off" \
    -daemonize -pidfile "$CDL_ROOT/qemu.pid"
printf 'Started Ubuntu VM on SSH port %s.\n' "$CDL_PORT"
