#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

###########################################################
#   Main Function                                         #
###########################################################

# Create kubernetes is available
if ! kubectl get ns >/dev/null 2>/dev/null; then
    echo 'Error: kubectl has no permission to access namespaces' >&2
    echo "NOTE: Please check \"${HOME}/.kube/config\" and K8s control planes" >&2
    exit 1
fi
