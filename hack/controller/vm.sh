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
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || fail "Missing value: $1"
    case "$1" in
        --root) CDL_ROOT=$2 ;;
        --ssh-port) CDL_PORT=$2 ;;
        *) fail "Unknown argument: $1" ;;
    esac
    shift 2
done
[ -d "$CDL_ROOT" ] || fail 'Supply the directory containing the Ubuntu cloud image base.img.'
CDL_ROOT=$(CDPATH= cd -- "$CDL_ROOT" && pwd -P)
[ -r "$CDL_ROOT/base.img" ] || fail 'The Ubuntu cloud image is required.'
[ ! -e "$CDL_ROOT/guest.qcow2" ] || fail 'This guest directory already contains a VM.'
case "$CDL_PORT" in ''|*[!0-9]*) fail 'Invalid SSH port.' ;; esac
[ "$CDL_PORT" -ge 1024 ] && [ "$CDL_PORT" -le 65535 ] || fail 'Invalid SSH port.'
[ -r /dev/kvm ] && [ -w /dev/kvm ] || fail 'KVM access is required.'
for CDL_TOOL in qemu-system-x86_64 qemu-img genisoimage ssh-keygen; do
    command -v "$CDL_TOOL" >/dev/null 2>&1 || fail "Missing VM tool: $CDL_TOOL"
done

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
qemu-system-x86_64 -name data-pond-ubuntu -machine q35,accel=kvm \
    -cpu host -smp 4 -m 4096 \
    -drive "file=$CDL_ROOT/guest.qcow2,format=qcow2,if=virtio" \
    -drive "file=$CDL_ROOT/seed.iso,format=raw,if=virtio,readonly=on" \
    -netdev "user,id=network,hostfwd=tcp:127.0.0.1:$CDL_PORT-:22" \
    -device virtio-net-pci,netdev=network \
    -object rng-random,filename=/dev/urandom,id=random \
    -device virtio-rng-pci,rng=random \
    -display none -serial "file:$CDL_ROOT/serial.log" -monitor none \
    -qmp "unix:$CDL_ROOT/monitor,server=on,wait=off" \
    -daemonize -pidfile "$CDL_ROOT/qemu.pid"
printf 'Started Ubuntu VM on SSH port %s.\n' "$CDL_PORT"
