#!/usr/bin/env bash

kernel="$1"
if [ ! -f "${kernel}" ]; then
    echo "Usage: $0 [kernel]" >&2
fi

# Define default parameters
ACCEL="${ACCEL:-kvm}"

set -x
exec qemu-system-x86_64 \
    -bios /usr/share/ovmf/OVMF.fd \
    -chardev stdio,id=char0,signal=on \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -display none \
    -kernel "${kernel}" \
    -m 64M \
    -machine q35,accel="$ACCEL" \
    -no-reboot \
    -serial chardev:char0 \
    -smp 2 \
    ${@:2} <&0
