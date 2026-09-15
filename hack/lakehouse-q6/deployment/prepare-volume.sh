#!/bin/sh
set -eu

expected_node="${Q6_STORAGE_NODE:?set Q6_STORAGE_NODE in .env}"
test "${NODE_NAME:?NODE_NAME is required}" = "$expected_node"

if find /data -mindepth 1 -maxdepth 1 ! -name lakehouse -print -quit |
    grep -q .; then
    echo "new PVC contains an unexpected top-level entry" >&2
    exit 1
fi

if [ -e /data/lakehouse ]; then
    test -d /data/lakehouse
    test ! -L /data/lakehouse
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
