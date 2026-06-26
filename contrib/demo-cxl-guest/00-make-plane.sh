#!/usr/bin/env bash
# 00-make-plane.sh — allocate the single host file that emulates the flat CXL
# memory plane. Both VMs carve their RAM and the shared region out of this one
# file at fixed, non-overlapping byte offsets (see env.sh for the layout).
#
# The file is created sparse with `truncate`, so it consumes no disk space until
# QEMU actually touches the pages. Place it on a real filesystem with enough
# free space (NOT tmpfs) when using large RAM sizes.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$HERE/env.sh"

if [[ -e "$PLANE" ]]; then
  cur=$(stat -c %s "$PLANE")
  if [[ "$cur" == "$PLANE_B" ]]; then
    echo "Plane already exists with the expected size; leaving it untouched."
    print_layout
    exit 0
  fi
  echo "WARNING: $PLANE exists but its size ($cur) != expected ($PLANE_B)."
  echo "Recreating it would discard any data the VMs previously wrote."
  echo "Remove it manually if you intend to reset:  rm -f '$PLANE'"
  exit 1
fi

mkdir -p "$(dirname "$PLANE")"
truncate -s "$PLANE_B" "$PLANE"

echo "Created CXL plane file."
print_layout
echo
echo "on-disk (sparse) usage right now:"
du -h "$PLANE"
