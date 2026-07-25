# Frozen Raw-Record Contract

> **Retired.** Historical evidence only. This contract cannot populate the
> active manuscript; see `RETIRED.md`.

This contract defines the exact tokens for
`RAW-RECORD-SCHEMA.csv`. It contains no measurement.

## Order and scheduled fields

The matrix has exactly thirty data rows in the byte-for-byte order of
`RUN-SHEET.csv`. The first six fields and the two configured fields repeat the
scheduled values exactly:

- `cell_index`: consecutive integers `1` through `30`;
- `block`: scheduling-cycle identifier `1` through `5`;
- `block_position`: within-cycle position `1` through `6`;
- `size_label`: `4KiB`, `1MiB`, or `16MiB` as scheduled;
- `size_bytes`: `4096`, `1048576`, or `16777216` as scheduled;
- `execution_form`: `native-rust` or `webassembly` as scheduled;
- `configured_duration_s`: `60`;
- `configured_concurrency`: `20`.

The frozen field name `block` denotes only an order-distribution scheduling
cycle. It is not a statistical block or pairing key.

## Successful-cell tokens

An analyzable row has all of the following:

- `prime_ok`: `true`;
- `analysis_duration_s`: a finite decimal in the inclusive interval
  `55.000`--`60.500`;
- `completed_gets`: a positive integer;
- `payload_bytes`: a finite positive decimal containing the distributed GET
  payload for the record-local analysis interval;
- `request_errors`: `0`;
- `s3_ok`: `true`;
- `length_ok`: `true`;
- `benchmark_exit`: `0`;
- `terminal_record_ok`: `true`;
- `serving_restarts`: `0`;
- `volume_errors`: `0`;
- `primary_failure_code`: `none`;
- `additional_failure_codes`: `none`;
- `cell_status`: `success`.

Exactly thirty such rows are required before the registered analyzer may emit a
summary. An empty field, surrounding whitespace, comma quoting, non-finite
number, extra column, blank row, missing row, extra row, or order mismatch is
invalid.

## Failed-cell preservation

A failed recorded cell remains at its scheduled row with `cell_status` set to
`failed`. Boolean predicates that failed use `false`; observed nonzero counts
and process exit values are recorded literally. If a field cannot exist because
the prime, process, terminal record, or analysis record was never produced, its
exact sentinel is `not-observed`. This sentinel is permitted only in a failed
row, and the registered analyzer rejects it by design. `primary_failure_code`
is the first applicable code in the following frozen order:

1. `prime_failed`
2. `configuration_mismatch`
3. `benchmark_exit_nonzero`
4. `terminal_record_missing`
5. `analysis_record_missing`
6. `analysis_duration_out_of_range`
7. `no_completed_get`
8. `request_error`
9. `s3_response_failure`
10. `object_length_mismatch`
11. `serving_unavailable`
12. `serving_restart`
13. `volume_io_error`
14. `volume_unavailable`
15. `volume_read_only`

Every other observed code is written to `additional_failure_codes` in the same
frozen order, separated by semicolons. No comma is permitted inside a field.
If no additional code applies, the token is `none`.

One failed cell, or a missing, duplicated, imbalanced, or out-of-order cell,
rejects the complete round. The failed matrix and indexed benchmark evidence
are preserved, but the analyzer is not used to generate statistics, a figure,
result bindings, or an improvement claim.
