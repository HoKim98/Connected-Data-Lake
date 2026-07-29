#!/usr/bin/env bash
# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prehibit errors
set -e -o pipefail

###########################################################
#   Create a namespace                                    #
###########################################################

namespace="$1"
if [ "x${namespace}" == 'x' ]; then
    echo "Usage: $0 [namespace]" >&2
    exit 1
fi
if ! kubectl get ns "${namespace}" >/dev/null 2>/dev/null; then
    echo "* Creating namespace: ${namespace}"
    kubectl create ns "${namespace}"
    kubectl label ns "${namespace}" org.ulagbulag.io/demo='connected-data-lake'
fi

###########################################################
#   Install Helm Chart                                    #
###########################################################

echo "* Installing Data Pond: ${namespace}"
helm repo add bitnami 'https://charts.bitnami.com/bitnami'
helm dependency build ./charts/data-pond
helm upgrade --install data-pond ./charts/data-pond \
    --namespace "${namespace}"
