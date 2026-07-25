# Practical Lakehouse Result-Binding Schema

## Admission

This schema may be instantiated only after the independently registered r10
network campaign in `experiments/indis26-lakehouse-q6-edma-02/` closes as one
valid capture and a second analyst reproduces it. It contains no placeholder
measurement and imports no record from the rejected r09 campaign.

The required evidence has exactly 12 records in six paired cycles. Each cycle
contains one DataFusion compute-pulls-data record and one Wasm+eDMA data
operation offloading record. Their alternating A/C order, path identifiers,
depth, warm-up identity, and global order must match `RUN-SHEET.csv`. No failed,
missing, shared, duplicate, replacement, or reordered record is admissible.

## Required raw evidence

Each record must preserve:

- campaign, experiment, cycle, position, and path;
- fixed snapshot, plan, query, and environment identities;
- monotonic timestamps and receive and transmit counters in both boundary
  tuples;
- all timestamped 100-millisecond interface-counter samples;
- canonical decimal scalar;
- process, storage, route, restart, and admission states;
- for the storage-node path, the complete storage-input range sequence.

The campaign record must preserve the UTC and monotonic ledger boundaries,
total charged seconds, namespace and volume isolation, complete schedule,
cleanup request, and every fail-closed decision.

## Reproduction

The independent reproducer must reconstruct:

1. exact bidirectional traffic for every record;
2. end-to-end elapsed time for every record;
3. every fixed-grid, overlap-weighted, zero-padded bandwidth sample;
4. each path's mean trace and mean completion time;
5. scalar equality across all 12 records and within every paired cycle;
6. equality of the registered operation, snapshot, parameters, plan, and
   storage-input range sequence across the paired paths;
7. condition and paired-difference means and 95% confidence intervals;
8. the exact paired traffic and elapsed-time sign-flip probabilities;
9. complete-path traffic and elapsed-time reductions;
10. the joint admission decision requiring both probabilities below 0.025.

Any mismatch blocks all manuscript bindings.

## Required bindings

The measured result file must define `MeasuredResultBindings` and all of the
following values from the independently reproduced campaign:

| Binding | Evidence-bound content |
|---|---|
| `AbstractResultSentence` | One result sentence reporting the complete traffic and elapsed-time reductions. It contains no statistical-test term and keeps the full abstract between 250 and 300 words. |
| `BandwidthTimeMax` | Readable horizontal-axis bound through the next 100-millisecond edge after the longest valid record. |
| `BandwidthYMax` | Readable vertical-axis bound above every plotted mean sample. |
| `ConventionalBandwidthCoordinates` | Mean fixed-grid step coordinates from the six compute-pulls-data records, including every bin edge and a terminal zero coordinate. |
| `OffloadBandwidthCoordinates` | Mean fixed-grid step coordinates from the six Wasm+eDMA records, including every bin edge and a terminal zero coordinate. |
| `ConventionalMeanCompletion` | Arithmetic-mean completion time from compute-pulls-data records. |
| `OffloadMeanCompletion` | Arithmetic-mean completion time from Wasm+eDMA records. |
| `ConventionalMeanTraffic` | Exact mean boundary-counter traffic from compute-pulls-data records, displayed in gibibytes. |
| `OffloadMeanTraffic` | Exact mean boundary-counter traffic from Wasm+eDMA records, displayed in gibibytes. |
| `FigureResultCaption` | Concise measured completion-time and traffic statement needed to read the fixed condition definitions and result markers independently. |
| `PracticalResultRows` | Two condition rows and one paired-contrast row with unambiguous comparators, confidence intervals, both exact probabilities, and scalar equality. |
| `NetworkResultParagraph` | Five-sentence result report covering both path values, both paired reductions, and the joint network-acceleration decision. |
| `StorageResultSentence` | One evidence-bound sentence reporting traffic and elapsed-time reductions under one Ops-provisioned storage path. |
| `DiscussionResultParagraph` | Five-sentence interpretation of the joint traffic, elapsed-time, and bandwidth-trace result. |
| `ConclusionResultSentence` | One sentence reporting only the admitted complete traffic and elapsed-time result. |

The result file may not define any binding from a discarded campaign, build,
access check, code test, partial schedule, or invalid measurement.

## Manuscript claim gate

The words `improvement`, `reduction`, `acceleration`, and equivalent positive
comparatives may describe the measured outcome only when the complete capture,
scalar and operation identity, traffic probability, elapsed-time probability,
and joint acceleration gates all pass. The complete difference is attributed
to the measured data operation offloading path: it includes Iceberg planning,
the selected network data path, storage-node execution, and Result Return.
