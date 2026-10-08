#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -eu

expected_node="${Q6_STORAGE_NODE:?set Q6_STORAGE_NODE in .env}"
[ "${NODE_NAME:?NODE_NAME is required}" = "$expected_node" ]
[ ! -e /data/control/LINEITEM_GENERATED ]

tpchgen-cli parquet \
    --scale-factor 100 \
    --tables lineitem \
    --parts 50 \
    --num-threads 8 \
    --compression SNAPPY \
    --row-group-bytes 134217728 \
    --output-dir /data/lakehouse/data \
    --no-progress

count="$(find /data/lakehouse/data/lineitem \
    -maxdepth 1 -type f -name '*.parquet' | wc -l)"
[ "$count" -eq 50 ]
printf '%s\n' "$count" > /data/control/lineitem-file-count
touch /data/control/LINEITEM_GENERATED
