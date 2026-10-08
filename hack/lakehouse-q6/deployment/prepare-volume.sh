#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -eu

expected_node="${Q6_STORAGE_NODE:?set Q6_STORAGE_NODE in .env}"
[ "${NODE_NAME:?NODE_NAME is required}" = "$expected_node" ]

if find /data -mindepth 1 -maxdepth 1 ! -name lakehouse -print -quit |
    grep -q .; then
    echo "new PVC contains an unexpected top-level entry" >&2
    exit 1
fi

if [ -e /data/lakehouse ]; then
    [ -d /data/lakehouse ]
    [ ! -L /data/lakehouse ]
    if find /data/lakehouse -mindepth 1 -print -quit | grep -q .; then
        echo "new PVC contains data below the expected root" >&2
        exit 1
    fi
fi

umask 027
mkdir -p \
    /data/control \
    /data/lakehouse/data/lineitem \
    /data/lakehouse/warehouse
