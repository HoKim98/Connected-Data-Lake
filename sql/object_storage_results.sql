SELECT
  -- Classify
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.json$', 1) AS scenario,
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.json$', 2) AS kind,
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.json$', 3) AS duration,
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.json$', 4) AS concurrency,
  REGEXP_EXTRACT(__filepath, '/([a-z]+)-([a-z]+)-d([0-9]+)-c([0-9]+)(-s([0-9]+))?.json$', 6) AS object_size,
  -- Throughput (Bytes)
    -- Basic Statistics
    COUNT(operations_throughput_bytes) AS throughput_bytes_count,
    AVG(operations_throughput_bytes) AS throughput_bytes_mean,
    VAR_SAMP(operations_throughput_bytes) AS throughput_bytes_variance,
    STDDEV_SAMP(operations_throughput_bytes) AS throughput_bytes_stddev,
    -- 95% Confidence Interval
    -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
    AVG(operations_throughput_bytes) - (1.96 * (STDDEV_SAMP(operations_throughput_bytes) / SQRT(COUNT(operations_throughput_bytes)))) AS throughput_bytes_ci95_lower,
    AVG(operations_throughput_bytes) + (1.96 * (STDDEV_SAMP(operations_throughput_bytes) / SQRT(COUNT(operations_throughput_bytes)))) AS throughput_bytes_ci95_upper,
  -- Throughput (Ops)
    -- Basic Statistics
    COUNT(operations_throughput_ops) AS throughput_ops_count,
    AVG(operations_throughput_ops) AS throughput_ops_mean,
    VAR_SAMP(operations_throughput_ops) AS throughput_ops_variance,
    STDDEV_SAMP(operations_throughput_ops) AS throughput_ops_stddev,
    -- 95% Confidence Interval
    -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
    AVG(operations_throughput_ops) - (1.96 * (STDDEV_SAMP(operations_throughput_ops) / SQRT(COUNT(operations_throughput_ops)))) AS throughput_ops_ci95_lower,
    AVG(operations_throughput_ops) + (1.96 * (STDDEV_SAMP(operations_throughput_ops) / SQRT(COUNT(operations_throughput_ops)))) AS throughput_ops_ci95_upper,
  -- Latency (Avg)
    -- Basic Statistics
    COUNT(operations_single_sized_requests_dur_avg_millis) AS latency_avg_count,
    AVG(operations_single_sized_requests_dur_avg_millis) AS latency_avg_mean,
    VAR_SAMP(operations_single_sized_requests_dur_avg_millis) AS latency_avg_variance,
    STDDEV_SAMP(operations_single_sized_requests_dur_avg_millis) AS latency_avg_stddev,
    -- 95% Confidence Interval
    -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
    AVG(operations_single_sized_requests_dur_avg_millis) - (1.96 * (STDDEV_SAMP(operations_single_sized_requests_dur_avg_millis) / SQRT(COUNT(operations_single_sized_requests_dur_avg_millis)))) AS latency_avg_ci95_lower,
    AVG(operations_single_sized_requests_dur_avg_millis) + (1.96 * (STDDEV_SAMP(operations_single_sized_requests_dur_avg_millis) / SQRT(COUNT(operations_single_sized_requests_dur_avg_millis)))) AS latency_avg_ci95_upper,
  -- Latency (P50)
    -- Basic Statistics
    COUNT(operations_single_sized_requests_dur_median_millis) AS latency_p50_count,
    AVG(operations_single_sized_requests_dur_median_millis) AS latency_p50_mean,
    VAR_SAMP(operations_single_sized_requests_dur_median_millis) AS latency_p50_variance,
    STDDEV_SAMP(operations_single_sized_requests_dur_median_millis) AS latency_p50_stddev,
    -- 95% Confidence Interval
    -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
    AVG(operations_single_sized_requests_dur_median_millis) - (1.96 * (STDDEV_SAMP(operations_single_sized_requests_dur_median_millis) / SQRT(COUNT(operations_single_sized_requests_dur_median_millis)))) AS latency_p50_ci95_lower,
    AVG(operations_single_sized_requests_dur_median_millis) + (1.96 * (STDDEV_SAMP(operations_single_sized_requests_dur_median_millis) / SQRT(COUNT(operations_single_sized_requests_dur_median_millis)))) AS latency_p50_ci95_upper,
  -- Latency (P90)
    -- Basic Statistics
    COUNT(operations_single_sized_requests_dur_90_millis) AS latency_p90_count,
    AVG(operations_single_sized_requests_dur_90_millis) AS latency_p90_mean,
    VAR_SAMP(operations_single_sized_requests_dur_90_millis) AS latency_p90_variance,
    STDDEV_SAMP(operations_single_sized_requests_dur_90_millis) AS latency_p90_stddev,
    -- 95% Confidence Interval
    -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
    AVG(operations_single_sized_requests_dur_90_millis) - (1.96 * (STDDEV_SAMP(operations_single_sized_requests_dur_90_millis) / SQRT(COUNT(operations_single_sized_requests_dur_90_millis)))) AS latency_p90_ci95_lower,
    AVG(operations_single_sized_requests_dur_90_millis) + (1.96 * (STDDEV_SAMP(operations_single_sized_requests_dur_90_millis) / SQRT(COUNT(operations_single_sized_requests_dur_90_millis)))) AS latency_p90_ci95_upper,
  -- Latency (P99)
    -- Basic Statistics
    COUNT(operations_single_sized_requests_dur_99_millis) AS latency_p99_count,
    AVG(operations_single_sized_requests_dur_99_millis) AS latency_p99_mean,
    VAR_SAMP(operations_single_sized_requests_dur_99_millis) AS latency_p99_variance,
    STDDEV_SAMP(operations_single_sized_requests_dur_99_millis) AS latency_p99_stddev,
    -- 95% Confidence Interval
    -- Expr: mean +/- (1.96 * (stddev / sqrt(count)))
    AVG(operations_single_sized_requests_dur_99_millis) - (1.96 * (STDDEV_SAMP(operations_single_sized_requests_dur_99_millis) / SQRT(COUNT(operations_single_sized_requests_dur_99_millis)))) AS latency_p99_ci95_lower,
    AVG(operations_single_sized_requests_dur_99_millis) + (1.96 * (STDDEV_SAMP(operations_single_sized_requests_dur_99_millis) / SQRT(COUNT(operations_single_sized_requests_dur_99_millis)))) AS latency_p99_ci95_upper
FROM read_csv_auto('benchmark/table/outputs-results-20260404.csv')
GROUP BY scenario, kind, duration, concurrency, object_size
ORDER BY scenario, kind, duration, concurrency, object_size
