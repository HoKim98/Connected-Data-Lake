# Native-Rust versus WebAssembly S3 GET bandwidth tooling

This dependency-free Rust project turns the frozen native-S3 bandwidth
pre-registration into three deterministic command-line tools. It does not launch
a gateway, contact Kubernetes, issue S3 requests, or contain measured paper
results.

## Fixed schedule

`runsheet` writes the complete 30-cell schedule to standard output:

```sh
cargo run --quiet --bin runsheet > runsheet.csv
```

The output is byte-identical to the frozen
`paper-indis-2026/experiments/indis26-native-s3-edma-01/RUN-SHEET.csv`. It fixes
the five order-distributed scheduling cycles, the three pre-registered object
sizes, alternating execution-form order, a 10-second prime, a 60-second
recording, and 20 threads. A cycle distributes order only and is not a
statistical block or pairing key. Rows within each cycle are numbered from 1
through 6; the frozen CSV field name remains `block`.

## Raw input

`analyze` reads one CSV document from standard input:

```sh
cargo run --quiet --bin analyze < raw.csv > summary.csv
```

The header must be exactly:

```text
cell_index,block,block_position,size_label,size_bytes,execution_form,prime_ok,configured_duration_s,configured_concurrency,analysis_duration_s,completed_gets,payload_bytes,request_errors,s3_ok,length_ok,benchmark_exit,terminal_record_ok,serving_restarts,volume_errors,primary_failure_code,additional_failure_codes,cell_status
```

The complete token contract is frozen in
`paper-indis-2026/experiments/indis26-native-s3-edma-01/RAW-RECORD-CONTRACT.md`.

Every row must appear in the exact 30-row schedule order and repeat its
scheduled cell, scheduling-cycle identifier under the frozen `block` field,
position, size, label, execution form, configured duration, and concurrency.
Only a complete successful campaign is analyzed:
the prime, S3, length, terminal-record, process-exit, restart, volume-error,
failure-code, and cell-status fields must all carry their fixed success values.
Boolean success values are the lower-case token `true`; the process exit,
restart count, and volume-error count are `0`; both failure-code fields are
`none`; and cell status is the lower-case token `success`.
`analysis_duration_s` must be within `55.0..=60.5`, `completed_gets` must be
positive, and `payload_bytes` must be a finite positive floating-point value.
The payload is not required to equal `completed_gets * size_bytes`: Warp can
report partial transferred bytes. CSV quoting, extra columns, extra rows,
missing rows, blank rows, non-finite numbers, and surrounding field whitespace
are rejected.

The analyzer requires exactly five valid observations for each execution form
at each object size. Payload bandwidth is
`8 * payload_bytes / (1e9 * analysis_duration_s)` Gb/s.

## Statistical output

The stable summary CSV contains one row per object size. Floating-point values
are printed with 17 digits after the decimal point in scientific notation.
For each execution form it reports the arithmetic mean and Student-t 95%
confidence interval. Each size comparison reports:

- native relative difference from WebAssembly;
- two-sided Welch t statistic, degrees of freedom, and p-value;
- pooled Cohen's d;
- Mann-Whitney U values and an exact two-sided p-value obtained by enumerating
  all `C(10,5) = 252` label permutations over midranks, including ties; and
- the frozen composite performance-improvement decision.

The composite criterion holds only when the native mean is higher, the
two-sided Welch p-value is below the exact Bonferroni threshold `0.05 / 3`, the
exact two-sided Mann-Whitney p-value is below `0.05`, and the native mean rank
is higher. The summary token is `accepted` when every condition holds and
`not-accepted` otherwise. `not-accepted` does not assert that no improvement or
difference exists. A zero Welch standard-error denominator or zero pooled
standard-deviation denominator produces `NaN` and cannot satisfy the decision.

## Warp timeseries aggregation

`aggregate` strictly reads the official Warp analysis CSV header from standard
input:

```sh
cargo run --quiet --bin aggregate < warp-analysis.csv
```

The exact accepted header is:

```text
index,op,host,duration_s,objects_per_op,bytes,full_ops,partial_ops,ops_started,ops_ended,errors,mb_per_sec,ops_ended_per_sec,objs_per_sec,start_time,end_time
```

Only rows whose `op` is exactly `GET` contribute. The command writes exactly
one headerless CSV data line in this order:
`analysis_duration_s,payload_bytes,completed_gets,request_errors`. Duration and
bytes are their respective sums; completed GETs and request errors are the
sums of `ops_ended` and `errors`. Floating-point sums use the same stable
full-precision representation as the analyzer.

## Tests

```sh
cargo test
```

Tests use synthetic values only. They cover the byte-for-byte schedule,
well-known and zero-denominator statistical results, all 252 Mann-Whitney
label assignments, strict raw and Warp parser rejection, partial-byte
acceptance, aggregation, and the three-size/five-observation analysis shape.
They do not create manuscript result macros or experiment result files.
