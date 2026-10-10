#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail

# Parse arguments
addr="$1"
if [ "x${addr}" == 'x' ]; then
    echo "Usage: $0 [NVMe PCI address]" >&2
    exit 1
fi

# Find the target device
device="/sys/bus/pci/devices/${addr}"
if [ ! -L "${device}" ]; then
    echo "Fatal: the PCI device ${addr} is absent" >&2
    exit 1
fi

# Reset, remove and rescan the device through polylogy
"$(dirname "$0")/control.sh" \
    "{\"op\":\"unbind\",\"function\":\"${addr}\"}" \
    "{\"op\":\"reset\",\"function\":\"${addr}\"}" \
    "{\"op\":\"remove\",\"function\":\"${addr}\"}" \
    '{"op":"rescan"}'
