WITH
  RawResultsData AS (
    SELECT
      __filepath, result_cmd,
      benchmark_index, hostname, phase,
      pipeline_background, pipeline_group, pipeline_index, pipeline_name, pipeline_steps,
      result_delta,
      scenario_name, scenraio_index,
    FROM read_csv_auto('benchmark/table/local-results-20260404.csv')
    UNION ALL
    SELECT 
      __filepath, result_cmd,
      benchmark_index, hostname, phase,
      pipeline_background, pipeline_group, pipeline_index, pipeline_name, pipeline_steps,
      result_delta,
      scenario_name, scenraio_index,
    FROM read_csv_auto('benchmark/table/offload-results-20260404.csv')
  ),
  RawStatData AS (
    SELECT * FROM read_csv_auto('benchmark/table/local-stat-20260404.csv')
    UNION ALL
    SELECT * FROM read_csv_auto('benchmark/table/offload-stat-20260404.csv')
  ),
  IndexedResultsData AS (
    SELECT *,
      -- File name
      REGEXP_EXTRACT(__filepath, '^(.+)/results\.json$', 1) AS filepath,
      REGEXP_EXTRACT(__filepath, '/([0-9]{8}T[0-9]{12})/', 1) AS timestamp,
      REPLACE(REGEXP_EXTRACT(scenario_name, 'log-filter-([-0-9a-z]+)$', 1), '-', '_') AS scenario,
      -- Attributes
      result_cmd LIKE '%/wasm%' AS __is_wasm,
    FROM RawResultsData
  ),
  IndexedStatData AS (
    SELECT *,
      -- File name
      REGEXP_EXTRACT(__filepath, '^(.+)/stat\.jsons$', 1) AS filepath,
      REGEXP_EXTRACT(__filepath, '/([0-9]{8}T[0-9]{12})/', 1) AS timestamp,
      REGEXP_EXTRACT(__filepath, '([0-9]+)-log-filter-([_0-9a-z]+)/([_0-9a-z]+)-[0-9]+-([_0-9a-z]+)-([_0-9a-z]+)-([_0-9a-z]+)/stat\.jsons$', 1) AS benchmark_index,
      REGEXP_EXTRACT(__filepath, '([0-9]+)-log-filter-([_0-9a-z]+)/([_0-9a-z]+)-[0-9]+-([_0-9a-z]+)-([_0-9a-z]+)-([_0-9a-z]+)/stat\.jsons$', 2) AS scenario,
      REGEXP_EXTRACT(__filepath, '([0-9]+)-log-filter-([_0-9a-z]+)/([_0-9a-z]+)-[0-9]+-([_0-9a-z]+)-([_0-9a-z]+)-([_0-9a-z]+)/stat\.jsons$', 3) AS phase,
      REGEXP_EXTRACT(__filepath, '([0-9]+)-log-filter-([_0-9a-z]+)/([_0-9a-z]+)-[0-9]+-([_0-9a-z]+)-([_0-9a-z]+)-([_0-9a-z]+)/stat\.jsons$', 4) AS pipeline_name,
      REGEXP_EXTRACT(__filepath, '([0-9]+)-log-filter-([_0-9a-z]+)/([_0-9a-z]+)-[0-9]+-([_0-9a-z]+)-([_0-9a-z]+)-([_0-9a-z]+)/stat\.jsons$', 5) AS hostname,
      REGEXP_EXTRACT(__filepath, '([0-9]+)-log-filter-([_0-9a-z]+)/([_0-9a-z]+)-[0-9]+-([_0-9a-z]+)-([_0-9a-z]+)-([_0-9a-z]+)/stat\.jsons$', 6) AS command_name,
      -- Last file lineno
      MAX(__lineno) OVER(PARTITION BY __filepath) AS max_lineno
    FROM RawStatData
  ),
  FilteredResultsData AS (
    SELECT *,
      MAX(__is_wasm) OVER(PARTITION BY hostname, scenario_name, benchmark_index) AS is_wasm,
    FROM IndexedResultsData
  ),
  FilteredStatData AS (
    SELECT *
    FROM IndexedStatData
    WHERE
      -- Skip 3 lines on both sides (0-indexed)
      __lineno >= 3 AND __lineno <= (max_lineno - 3)
  ),
  AggData AS (
    SELECT S.*,
      R.__is_wasm,
      R.pipeline_group, R.pipeline_index,
      R.result_delta,
      R.scenraio_index
    FROM FilteredStatData S
    LEFT JOIN FilteredResultsData R
      -- ON S.filepath LIKE CONCAT(R.filepath, '%')
      ON S.hostname = R.hostname
      AND S.timestamp = R.timestamp
      AND S.benchmark_index = R.benchmark_index
      AND S.scenario = R.scenario
      AND S.phase = R.phase
      AND S.pipeline_name = R.pipeline_name
  ),
  FilteredAggData AS (
    SELECT *,
      CAST(benchmark_index AS INT) >= 2 AS is_io_uring,
      MAX(__is_wasm) OVER(PARTITION BY scenario, benchmark_index) AS is_wasm,
    FROM AggData
    WHERE cpu_usage != '0.0'
  ),
  Dataset AS (
    SELECT *,
      -- Duration (tick = 200ms)
      (MAX(__lineno) OVER(PARTITION BY __filepath) - MIN(__lineno) OVER(PARTITION BY __filepath)) / 5 AS duration
    FROM FilteredAggData
  ),
  Output AS (
    SELECT
      -- Classify
      IF(scenario = 'curl', 'offload', 'local') AS scenario,
      hostname,
      command_name AS kind,
      IF(is_io_uring OR command_name != 'wasm_direct_gateway', 'io-uring', 'busy-poll') AS backend,
      IF(is_wasm, 'wasmtime', 'native') AS runtime,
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
        AVG(memory) + (1.96 * (STDDEV_SAMP(memory) / SQRT(COUNT(memory)))) AS memory_ci95_upper,
      -- Duration
        -- Basic Statistics
        COUNT(duration) AS duration_count,
        AVG(duration) AS duration_mean,
        VAR_SAMP(duration) AS duration_variance,
        STDDEV_SAMP(duration) AS duration_stddev,
        -- 95% Confidence Interval
        -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
        AVG(duration) - (1.96 * (STDDEV_SAMP(duration) / SQRT(COUNT(duration)))) AS duration_ci95_lower,
        AVG(duration) + (1.96 * (STDDEV_SAMP(duration) / SQRT(COUNT(duration)))) AS duration_ci95_upper,
    FROM Dataset
    WHERE command_name IN ('grep', 'wasm_direct_gateway', 'wasm_direct_scenario_log_filter_local')
    GROUP BY scenario, hostname, command_name, backend, runtime
    ORDER BY scenario, hostname, command_name, backend, runtime
  )
SELECT *
FROM Output