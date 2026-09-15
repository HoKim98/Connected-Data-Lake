#!/bin/sh
set -eu

# Reproduction step 1: materialize the immutable Iceberg snapshot.
# Runs inside the storage pod after the line-item data has been generated.
# The registered snapshot holds the TPC-H scale-factor-100 line-item table
# as 50 Parquet data files.

test -f /data/control/LINEITEM_GENERATED
test ! -e /data/control/MATERIALIZATION_COMPLETE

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

test "$(jq -r '.file_count' /data/control/materialization.json)" -eq 50
touch /data/control/MATERIALIZATION_COMPLETE
