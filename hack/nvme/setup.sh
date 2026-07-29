#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

# Parse arguments
addr="$1"
if [ "x${addr}" == 'x' ]; then
    echo "Usage: $0 [NVMe PCI address] [...args]" >&2
    exit 1
fi

# Enable hugepages-2048kB
for node in $(find /sys/devices/system/node -maxdepth 1 -mindepth 1 -name 'node*' -type d); do
    echo 512 | sudo tee "${node}/hugepages/hugepages-2048kB/nr_hugepages" >/dev/null
done

# Find the target device
device="/sys/bus/pci/devices/${addr}"
if [ ! -L "${device}" ]; then
    echo "Fatal: PCI device not found: ${addr}" >&2
    exit 1
fi

# Parse the IOMMU group ID if exists
dev_iommu_group=""
iommu_group_id=""
if [ -L "${device}/iommu_group" ]; then
    iommu_group_id="$(basename "$(readlink "${device}/iommu_group")")"
    dev_iommu_group="/dev/vfio/${iommu_group_id}"
fi

# Unbind the driver if exists
if [ -L "${device}/driver" ]; then
    driver="$(realpath "${device}/$(readlink "${device}/driver")")"
    echo "${addr}" | sudo tee "${driver}/unbind" >/dev/null
    while [ -L "${device}/driver" ]; do sleep 0.01; done
fi

# Select the proper driver
driver_name='uio_pci_generic'
if [ "x${iommu_group_id}" != 'x' ]; then
    driver_name='vfio-pci'
fi

# Load the driver
sudo modprobe "${driver_name}"

driver="/sys/bus/pci/drivers/${driver_name}"
until [ -d "${driver}" ]; do sleep 0.01; done

# Bind the driver
echo "${driver_name}" | sudo tee "${device}/driver_override" >/dev/null
echo "${addr}" | sudo tee "${driver}/bind" >/dev/null
until [ -L "${device}/driver" ]; do sleep 0.01; done

if [ "x${iommu_group_id}" != 'x' ]; then
    until [ -c "${dev_iommu_group}" ]; do sleep 0.01; done
fi

if [ "x${iommu_group_id}" != 'x' ]; then
    sudo chown "$(id -u):$(id -g)" /dev/vfio/vfio "${dev_iommu_group}"
fi
