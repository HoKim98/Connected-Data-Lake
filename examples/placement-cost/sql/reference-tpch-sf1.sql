-- Independent oracle on source Parquet inputs. No performance time is collected.
SET threads=2;
SELECT count(*) AS result_rows,
       sum(CAST(l.l_extendedprice * 100 AS BIGINT)::HUGEINT *
           CAST(o.o_totalprice * 100 AS BIGINT)::HUGEINT)::VARCHAR AS sum_coefficient
FROM read_parquet('/mnt/build/landscape/work/cost-tpch-sf1-a2/lineitem.parquet') l
JOIN read_parquet('/mnt/build/landscape/work/cost-tpch-sf1-a2/orders.parquet') o
ON l.l_orderkey=o.o_orderkey;
