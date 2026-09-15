-- Independent exact-row oracle for the explicitly generated SF=0.01 inputs.
-- Monetary decimal coefficients have scale 2 each; joined product scale is 4.
SET threads=1;
SELECT l.file_row_number AS left_id, o.file_row_number AS right_id,
       l.l_orderkey AS key,
       (CAST(l.l_extendedprice * 100 AS BIGINT)::HUGEINT *
        CAST(o.o_totalprice * 100 AS BIGINT)::HUGEINT)::VARCHAR AS value
FROM read_parquet('/mnt/build/landscape/work/cost-input-validation-a2/lineitem.parquet', file_row_number=true) l
JOIN read_parquet('/mnt/build/landscape/work/cost-input-validation-a2/orders.parquet', file_row_number=true) o
ON l.l_orderkey=o.o_orderkey
ORDER BY left_id,right_id;
