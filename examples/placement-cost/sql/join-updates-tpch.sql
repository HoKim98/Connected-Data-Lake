-- The point cycles `--mutations point` replays, over the TPC-H Parquet
-- relations `prepare` generates. Row identities are Parquet row numbers, the
-- way the snapshot import numbers them. Cycle c deletes left row c, moves
-- right row 0 to key 1, inserts left row (left rows + c) on key 1 and moves
-- left row 0 between NULL and key 2; cycles 3 and 6 select
-- left.value >= 1000000, the others left.value >= 0. Each cycle writes its
-- joined rows and their value sum.
SET threads=1;
CREATE TEMP TABLE l AS SELECT file_row_number AS id, l_orderkey AS key, CAST(l_extendedprice * 100 AS BIGINT) AS value FROM read_parquet('@ENV{PLACEMENT_LINEITEM}@', file_row_number=true);
CREATE TEMP TABLE r AS SELECT file_row_number AS id, o_orderkey AS key, CAST(o_totalprice * 100 AS BIGINT) AS value FROM read_parquet('@ENV{PLACEMENT_ORDERS}@', file_row_number=true);
CREATE TEMP TABLE n AS SELECT count(*) AS rows FROM l;
CREATE TEMP TABLE result(cycle INTEGER, result_rows UBIGINT, result_sum HUGEINT);
INSERT INTO result SELECT 0, count(*), sum(l.value::HUGEINT * r.value::HUGEINT) FROM l JOIN r USING (key);
DELETE FROM l WHERE id = 1;
UPDATE r SET key = 1, value = 201 WHERE id = 0;
INSERT INTO l SELECT rows + 1, 1, 3334 FROM n;
UPDATE l SET key = NULL, value = 54322 WHERE id = 0;
INSERT INTO result SELECT 1, count(*), sum(l.value::HUGEINT * r.value::HUGEINT) FROM l JOIN r USING (key) WHERE l.value >= 0;
DELETE FROM l WHERE id = 2;
UPDATE r SET key = 1, value = 202 WHERE id = 0;
INSERT INTO l SELECT rows + 2, 1, 3335 FROM n;
UPDATE l SET key = 2, value = 54323 WHERE id = 0;
INSERT INTO result SELECT 2, count(*), sum(l.value::HUGEINT * r.value::HUGEINT) FROM l JOIN r USING (key) WHERE l.value >= 0;
DELETE FROM l WHERE id = 3;
UPDATE r SET key = 1, value = 203 WHERE id = 0;
INSERT INTO l SELECT rows + 3, 1, 3336 FROM n;
UPDATE l SET key = NULL, value = 54324 WHERE id = 0;
INSERT INTO result SELECT 3, count(*), sum(l.value::HUGEINT * r.value::HUGEINT) FROM l JOIN r USING (key) WHERE l.value >= 1000000;
DELETE FROM l WHERE id = 4;
UPDATE r SET key = 1, value = 204 WHERE id = 0;
INSERT INTO l SELECT rows + 4, 1, 3337 FROM n;
UPDATE l SET key = 2, value = 54325 WHERE id = 0;
INSERT INTO result SELECT 4, count(*), sum(l.value::HUGEINT * r.value::HUGEINT) FROM l JOIN r USING (key) WHERE l.value >= 0;
DELETE FROM l WHERE id = 5;
UPDATE r SET key = 1, value = 205 WHERE id = 0;
INSERT INTO l SELECT rows + 5, 1, 3338 FROM n;
UPDATE l SET key = NULL, value = 54326 WHERE id = 0;
INSERT INTO result SELECT 5, count(*), sum(l.value::HUGEINT * r.value::HUGEINT) FROM l JOIN r USING (key) WHERE l.value >= 0;
DELETE FROM l WHERE id = 6;
UPDATE r SET key = 1, value = 206 WHERE id = 0;
INSERT INTO l SELECT rows + 6, 1, 3339 FROM n;
UPDATE l SET key = 2, value = 54327 WHERE id = 0;
INSERT INTO result SELECT 6, count(*), sum(l.value::HUGEINT * r.value::HUGEINT) FROM l JOIN r USING (key) WHERE l.value >= 1000000;
COPY (SELECT * FROM result ORDER BY cycle) TO '@ENV{PLACEMENT_RESULT}@' (HEADER, DELIMITER ',');
