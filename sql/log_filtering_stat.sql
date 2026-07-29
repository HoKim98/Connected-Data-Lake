WITH
  RawData AS (
    SELECT *,
      -- Last file lineno
      MAX(__lineno) OVER(PARTITION BY __filepath) AS max_lineno
    FROM read_csv_auto('benchmark/table/local-stat.csv')
  ),
  FilteredData AS (
    SELECT *
    FROM RawData
    WHERE
      -- Skip 3 lines on both sides (0-indexed)
      __lineno > 2 AND __lineno <= (max_lineno - 3)
      -- Use benchmark
      AND __filepath LIKE '%-log-filter-local/benchmark-0-benchmark-%'
  )
SELECT
  -- Classify
  REGEXP_EXTRACT(__filepath, '([_a-z0-9]+)-([_a-z0-9]+)/stat\.jsons$', 1) AS nodename,
  REGEXP_EXTRACT(__filepath, '([_a-z0-9]+)-([_a-z0-9]+)/stat\.jsons$', 2) AS kind,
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
GROUP BY nodename, kind
ORDER BY nodename, kind
