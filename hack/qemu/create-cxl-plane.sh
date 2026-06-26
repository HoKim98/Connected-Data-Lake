#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

###########################################################
#   Parse environment variables                           #
###########################################################

# Set common environment variables
WORKDIR="${WORKDIR:-$(realpath "$(dirname "$0")/../../")}"

# Set CXL plane configuration environment variables [1/2]
CXL_PLANE_NAME="${CXL_PLANE_NAME:-cxl_plane}"
CXL_PLANE_SIZE="${CXL_PLANE_SIZE:-6G}"

# Set CXL plane configuration environment variables [2/2]
CXL_PLANE_PATH="${CXL_PLANE_PATH:-${WORKDIR}/target/qemu/cxl/${CXL_PLANE_NAME}.raw}"
CXL_PLANE_SIZE_B="$(numfmt --from=iec "${CXL_PLANE_SIZE}")"  # to_bytes

# Show common environment variables
echo '# Common environment variables'
echo "WORKDIR=${WORKDIR}  "
echo

# Show CXL plane configuration environment variables
echo '# CXL plane configuration environment variables'
echo "CXL_PLANE_NAME=${CXL_PLANE_NAME}  "
echo "CXL_PLANE_PATH=${CXL_PLANE_PATH}  "
echo "CXL_PLANE_SIZE=${CXL_PLANE_SIZE}  "
echo

###########################################################
#   Create a CXL plane file                               #
###########################################################

# Validate size
if [[ -e "${CXL_PLANE_PATH}" ]]; then
    cur_b=$(stat -c %s "${CXL_PLANE_PATH}")
    if [[ "${cur_b}" == "${CXL_PLANE_SIZE_B}" ]]; then
        # Already exists; do nothing
        exit 0
    fi
    echo "* ERROR: ${CXL_PLANE_PATH} exists but its size (${cur_b}) != expected (${CXL_PLANE_SIZE})." >&2
    echo "* NOTE: Recreating it would discard any data the VMs previously wrote." >&2
    echo "* NOTE: Remove it manually if you intend to reset:  rm -f '${CXL_PLANE_PATH}'" >&2
    exit 1
fi

# Create
mkdir -p "$(dirname "${CXL_PLANE_PATH}")"
truncate -s "${CXL_PLANE_SIZE_B}" "${CXL_PLANE_PATH}"
