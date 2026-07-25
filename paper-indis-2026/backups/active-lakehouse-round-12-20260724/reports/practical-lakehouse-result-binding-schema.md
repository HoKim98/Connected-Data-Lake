# Practical Lakehouse Result-Binding Schema

## Admission

This schema may be instantiated only after
`experiments/indis26-lakehouse-q6-edma-01/` closes as one valid campaign and a
second analyst reproduces it. It contains no placeholder measurement.

The required evidence has exactly 30 disjoint records: twelve records from six
two-path core cycles and eighteen records from six three-path practical cycles.
Every row must match `RUN-SHEET.csv`. No failed, missing, shared, duplicate,
replacement, or reordered record is admissible.

## Required raw evidence

Each record must preserve:

- campaign, experiment, cycle, position, and path;
- fixed snapshot, plan, query, and environment identities;
- monotonic timestamps and receive and transmit counters in both boundary
  tuples;
- all timestamped 100-millisecond interface-counter samples;
- canonical decimal scalar;
- process, storage, route, restart, and admission states;
- for both storage-node paths, the complete storage-input range multiset.

The campaign record must preserve the UTC and monotonic ledger boundaries,
total charged seconds, namespace and volume isolation, complete schedule,
cleanup request, and every fail-closed decision.

## Reproduction

The independent reproducer must reconstruct:

1. exact bidirectional traffic for every record;
2. end-to-end elapsed time for every record;
3. every fixed-grid, overlap-weighted, zero-padded bandwidth sample;
4. each path's mean trace and mean completion time;
5. scalar equality across all 30 records;
6. equality of the core serial and batch-eDMA storage-input range multisets;
7. condition and paired-difference means and 95% confidence intervals;
8. the core probability, the two practical intersection-union component
   probabilities, and the descriptive A-to-B paired interval;
9. complete-path, serial-offloading, and batch-scheduling reductions;
10. the five-part admission decision with disjoint core and practical evidence.

Any mismatch blocks all manuscript bindings.

## Required bindings

The measured result file must define `MeasuredResultBindings` and all of the
following values from the independently reproduced campaign:

| Binding | Evidence-bound content |
|---|---|
| `AbstractResultSentence` | One result sentence reporting the complete traffic and elapsed-time reductions. It contains no statistical-test term and keeps the full abstract between 250 and 300 words. |
| `BandwidthTimeMax` | Readable horizontal-axis bound above the longest valid practical record; core records do not set this bound. |
| `BandwidthYMax` | Readable vertical-axis bound above every plotted mean sample. |
| `ConventionalBandwidthCoordinates` | Mean fixed-grid step coordinates from practical compute-pulls-data records, including every bin edge and a terminal zero coordinate. |
| `SerialBandwidthCoordinates` | Mean fixed-grid step coordinates from practical serial-eDMA records, including every bin edge and a terminal zero coordinate. |
| `BatchBandwidthCoordinates` | Mean fixed-grid step coordinates from practical batch-eDMA records, including every bin edge and a terminal zero coordinate. |
| `ConventionalMeanCompletion` | Arithmetic-mean completion time from practical compute-pulls-data records. |
| `SerialMeanCompletion` | Arithmetic-mean completion time from practical serial-eDMA records. |
| `BatchMeanCompletion` | Arithmetic-mean completion time from practical batch-eDMA records. |
| `ConventionalMeanTraffic` | Exact mean boundary-counter traffic from practical compute-pulls-data records, displayed in gibibytes. |
| `SerialMeanTraffic` | Exact mean boundary-counter traffic from practical serial-eDMA records, displayed in gibibytes. |
| `BatchMeanTraffic` | Exact mean boundary-counter traffic from practical batch-eDMA records, displayed in gibibytes. |
| `FigureResultCaption` | Concise measured completion-time and traffic statement needed to read the fixed condition definitions and result markers independently. |
| `PracticalResultRows` | Three practical-condition rows plus the descriptive serial-offloading and complete-path contrast rows, with unambiguous comparators, confidence intervals, the two practical probabilities, and scalar equivalence. |
| `CoreContrastRow` | One serial-to-batch contrast row derived only from the twelve core records, including its confidence interval, exact probability, traffic guard, and scalar equivalence. |
| `NetworkResultParagraph` | Five-to-seven-sentence result report covering the three path values, joint practical decision, and separate scheduling decision. |
| `StorageResultSentence` | One evidence-bound sentence confirming unchanged provisioned storage throughout the valid campaign. |
| `DiscussionResultParagraph` | Five-to-seven-sentence interpretation of the joint network-performance result and separate scheduling result against Connected's input/output-versus-computing question. |
| `ConclusionResultSentence` | One sentence reporting only the admitted complete traffic and elapsed-time result. |

The result file may not define any binding from a discarded campaign, build,
access check, code test, partial schedule, or invalid measurement.

## Manuscript claim gate

The words `improvement`, `reduction`, `acceleration`, and equivalent positive
comparatives may describe a measured outcome only when all five registered
admission conditions pass. Condition-specific observations may be reported
without a complete acceleration claim only when the complete campaign is valid
and the corresponding predeclared estimate, interval, test, or guard is
reproduced.

The manuscript may report the practical A-to-B comparison only as a
system-level serial-offloading contrast; it may not assign the complete
difference to Result Return alone. It may attribute the core B-to-C comparison
to this paper's registered eDMA-mediated scheduling contrast only when the Wasm application, input/output path, range
multiset, query semantics, result representation, and result transport are
identical. Practical B-to-C records may not support that core attribution.
