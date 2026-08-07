#!/usr/bin/env bash

# guest-setup.sh — RUN THIS INSIDE EACH GUEST (as root), after the VM has booted.
#
# It turns the emulated CXL Type-3 volatile device into a /dev/daxN.N character
# device that the cxl-ipc user app can mmap. The flow (create-region -> online
# -> reconfigure to devdax) is the one documented by MemVerge for QEMU CXL
# shared-memory devices:
#   https://memverge.ai/cxl-qemuemulating-cxl-shared-memory-devices-in-qemu/
# and the upstream kernel CXL docs:
#   https://docs.kernel.org/driver-api/cxl/index.html
#
# Run it identically on BOTH guests. Each guest ends up with its own /dev/daxN.N
# handle onto the very same shared host bytes.

set -euo pipefail
set -x

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (the CXL/dax sysfs and daxctl operations require it)." >&2
  exit 1
fi

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "ERROR: '$1' not found in the guest." >&2
    echo "Install the CXL/DAX userspace, e.g.:" >&2
    echo "  Fedora/RHEL : dnf install -y cxl-cli daxctl" >&2
    echo "  Debian/Ubuntu: apt-get install -y cxl-cli daxctl" >&2
    exit 1
  }
}
need cxl
need daxctl

echo "== loading CXL / DAX modules (ignore if built-in) =="
for m in cxl_acpi cxl_core cxl_port cxl_mem cxl_pci dax dax_cxl device_dax kmem; do
  modprobe "$m" 2>/dev/null || true
done

echo "== CXL memdevs seen by the guest =="
cxl list -M || true
if ! cxl list -M | grep -q '"memdev"'; then
  echo "ERROR: no CXL memdev present. The guest kernel likely lacks CXL support." >&2
  echo "Rebuild the guest kernel with the options in kernel/cxl-kernel.config." >&2
  exit 1
fi

# First memdev (this prototype attaches exactly one Type-3 device per VM).
MEMDEV="$(cxl list -M | awk -F'"' '/"memdev"/{print $4; exit}')"
echo "using memdev: ${MEMDEV:?could not parse memdev}"

# Root decoder that can host a RAM region.
DECODER="$(cxl list -D -d root | awk -F'"' '/"decoder"/{print $4; exit}')"
if [[ -z "${DECODER:-}" ]]; then
  echo "ERROR: no root decoder found (cxl list -D -d root returned nothing)." >&2
  exit 1
fi
echo "using root decoder: $DECODER"

echo "== creating a volatile (ram) region across the device =="
# -t ram : volatile; -w 1 : single device (no interleave); -g 4096 : granularity.

REGION_JSON="$(cxl create-region -m -t ram -d "$DECODER" -w 1 -g 4096 "$MEMDEV")" || dmesg | tail -n 100
echo "$REGION_JSON"

echo "== bringing the new dax device into devdax mode =="
# Convert any system-ram dax devices to raw devdax so user space can mmap them.
daxctl reconfigure-device --mode=devdax --force all || true

echo
echo "== resulting DAX devices =="
daxctl list || true

DAXDEV="$(daxctl list | awk -F'"' '/"chardev"/{print $4; exit}')"
if [[ -n "${DAXDEV:-}" ]]; then
  echo
  echo "READY: /dev/${DAXDEV}   (G=/opt/cxl/libdemo_cxl_guest.so, R=/opt/cxl/cxl-guest-runner)"
  echo "On VM1:  \$R init --path /dev/${DAXDEV} --size 1G --guest \$G          # once, formats the region"
  echo "         \$R echo --path /dev/${DAXDEV} --size 1G --guest \$G --node 1"
  echo "On VM2:  \$R ping --path /dev/${DAXDEV} --size 1G --guest \$G --node 2 --count 1000"
else
  echo "WARNING: could not identify a /dev/dax device; inspect 'daxctl list' output above." >&2
fi

###

modprobe cxl_core cxl_port cxl_mem cxl_pci dax dax_cxl device_dax kmem

cxl create-region -m -t ram -d "decoder0.0" -w 1 -g 4096 "mem0"

daxctl reconfigure-device --mode=devdax --force all

daxctl list
