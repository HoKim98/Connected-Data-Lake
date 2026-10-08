#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -eu

expected_node="${Q6_STORAGE_NODE:?set Q6_STORAGE_NODE in .env}"
[ "${NODE_NAME:?NODE_NAME is required}" = "$expected_node" ]
[ -f /data/control/LINEITEM_GENERATED ]
[ ! -e /data/control/MATERIALIZATION_COMPLETE ]

/opt/lakehouse/materializer \
    --endpoint http://127.0.0.1:7070 \
    --access "${S3_ACCESS_KEY:?S3_ACCESS_KEY is required}" \
    --secret "${S3_SECRET_KEY:?S3_SECRET_KEY is required}" \
    --region us-east-1 \
    --warehouse s3a://lakehouse/warehouse \
    --table-location s3a://lakehouse/warehouse/tpch/lineitem \
    --input-local-dir /data/lakehouse/data \
    --input-s3-prefix s3a://lakehouse/data \
    --output /data/control/materialization.json

[ "$(jq -r '.file_count' /data/control/materialization.json)" -eq 50 ]
case "$(jq -r '.final_metadata_uri' /data/control/materialization.json)" in
    s3://lakehouse/warehouse/*|s3a://lakehouse/warehouse/*|s3n://lakehouse/warehouse/*)
        ;;
    *)
        echo "materializer returned an unexpected metadata URI" >&2
        exit 1
        ;;
esac

chmod -R a-w /data/lakehouse/data /data/lakehouse/warehouse
touch /data/control/MATERIALIZATION_COMPLETE
