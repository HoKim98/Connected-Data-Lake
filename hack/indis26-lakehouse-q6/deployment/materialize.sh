#!/bin/sh
set -eu

expected_node=2faafb35-ff5c-03d8-1000-cb99fc9dfac0
test "${NODE_NAME:?NODE_NAME is required}" = "$expected_node"
test -f /data/control/LINEITEM_GENERATED
test ! -e /data/control/MATERIALIZATION_COMPLETE

/opt/indis26/materializer \
    --endpoint http://127.0.0.1:7070 \
    --access "${S3_ACCESS_KEY:?S3_ACCESS_KEY is required}" \
    --secret "${S3_SECRET_KEY:?S3_SECRET_KEY is required}" \
    --region us-east-1 \
    --warehouse s3a://indis26/warehouse \
    --table-location s3a://indis26/warehouse/tpch/lineitem \
    --input-local-dir /data/indis26/data \
    --input-s3-prefix s3a://indis26/data \
    --output /data/control/materialization.json

test "$(jq -r '.file_count' /data/control/materialization.json)" -eq 50
case "$(jq -r '.final_metadata_uri' /data/control/materialization.json)" in
    s3://indis26/warehouse/*|s3a://indis26/warehouse/*|s3n://indis26/warehouse/*)
        ;;
    *)
        echo "materializer returned an unexpected metadata URI" >&2
        exit 1
        ;;
esac

chmod -R a-w /data/indis26/data /data/indis26/warehouse
touch /data/control/MATERIALIZATION_COMPLETE

