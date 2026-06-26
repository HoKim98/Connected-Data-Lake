#!/usr/bin/env bash
# run-vm2.sh — boot VM2. Its entire RAM is the plane slice at offset $VM_RAM; it
# maps the SAME shared CXL slice as VM1. Run 00-make-plane.sh first.
set -euo pipefail
export VM_INDEX=2
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib-launch.sh"
