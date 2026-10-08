-- The join every placement runs, over the TPC-H Parquet relations `prepare`
-- generates: lineitem keyed by l_orderkey, orders keyed by o_orderkey, each
-- price as its scale-two integer coefficient, so a product carries scale four.
SET threads=2;
SELECT count(*) AS result_rows,
       sum(CAST(l.l_extendedprice * 100 AS BIGINT)::HUGEINT *
           CAST(o.o_totalprice * 100 AS BIGINT)::HUGEINT)::VARCHAR AS result_sum
FROM read_parquet('@ENV{PLACEMENT_LINEITEM}@') l
JOIN read_parquet('@ENV{PLACEMENT_ORDERS}@') o
ON l.l_orderkey = o.o_orderkey;
