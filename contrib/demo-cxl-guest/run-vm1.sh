#!/usr/bin/env bash
# run-vm1.sh — boot VM1. Its entire RAM is the plane slice at offset 0; it also
# maps the shared CXL slice. Run 00-make-plane.sh first.
set -euo pipefail
export VM_INDEX=1
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib-launch.sh"
