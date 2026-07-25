#!/bin/sh
set -eu

expected_node=2faafb35-ff5c-03d8-1000-cb99fc9dfac0
test "${NODE_NAME:?NODE_NAME is required}" = "$expected_node"

if find /data -mindepth 1 -maxdepth 1 ! -name indis26 -print -quit |
    grep -q .; then
    echo "new PVC contains an unexpected top-level entry" >&2
    exit 1
fi

if [ -e /data/indis26 ]; then
    test -d /data/indis26
    test ! -L /data/indis26
    if find /data/indis26 -mindepth 1 -print -quit | grep -q .; then
        echo "new PVC contains data below the expected root" >&2
        exit 1
    fi
fi

umask 027
mkdir -p \
    /data/control \
    /data/indis26/data/lineitem \
    /data/indis26/warehouse
