#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail

###########################################################
#   Main Function                                         #
###########################################################

# Check that kubectl reads the namespaces
if ! kubectl get ns >/dev/null 2>/dev/null; then
    echo 'Error: kubectl needs permission to read namespaces' >&2
    echo "Check \"${HOME}/.kube/config\" and the K8s control planes" >&2
    exit 1
fi
