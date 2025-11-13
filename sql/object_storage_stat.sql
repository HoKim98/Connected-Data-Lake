WITH
  RawData AS (
    SELECT *,
      -- Last file lineno
      MAX(__lineno) OVER(PARTITION BY __filepath) AS max_lineno
    FROM read_csv_auto('benchmark/table/outputs-stat-20260404.csv')
  ),
  FilteredData AS (
    SELECT *
    FROM RawData
    WHERE
      -- Skip 15 lines on both sides (0-indexed)
      __lineno >= 15 AND __lineno <= (max_lineno - 15)
      -- Use benchmark
  )
SELECT
  -- Classify
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.stat$', 1) AS scenario,
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.stat$', 2) AS kind,
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.stat$', 3) AS duration,
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.stat$', 4) AS concurrency,
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.stat$', 6) AS object_size,
  -- CPU
    -- Basic Statistics
    COUNT(cpu_usage) AS cpu_count,
    AVG(cpu_usage) AS cpu_mean,
    VAR_SAMP(cpu_usage) AS cpu_variance,
    STDDEV_SAMP(cpu_usage) AS cpu_stddev,
    -- 95% Confidence Interval
    -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
    AVG(cpu_usage) - (1.96 * (STDDEV_SAMP(cpu_usage) / SQRT(COUNT(cpu_usage)))) AS cpu_ci95_lower,
    AVG(cpu_usage) + (1.96 * (STDDEV_SAMP(cpu_usage) / SQRT(COUNT(cpu_usage)))) AS cpu_ci95_upper,
  -- Memory
    -- Basic Statistics
    COUNT(memory) AS memory_count,
    AVG(memory) AS memory_mean,
    VAR_SAMP(memory) AS memory_variance,
    STDDEV_SAMP(memory) AS memory_stddev,
    -- 95% Confidence Interval
    -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
    AVG(memory) - (1.96 * (STDDEV_SAMP(memory) / SQRT(COUNT(memory)))) AS memory_ci95_lower,
    AVG(memory) + (1.96 * (STDDEV_SAMP(memory) / SQRT(COUNT(memory)))) AS memory_ci95_upper
FROM FilteredData
GROUP BY scenario, kind, duration, concurrency, object_size
ORDER BY scenario, kind, duration, concurrency, object_size
