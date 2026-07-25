# INDIS26 Raw Evidence Contract

## Authority and scope

This contract governs the thirty timed records in `RUN-SHEET.csv`, their
immediately preceding warm-up evidence, and the final campaign-admission
object. `RAW-RECORD-SCHEMA.csv` is the machine-readable field dictionary.
`PRE-REGISTRATION.md` governs the scientific design. A conflict, missing field,
placeholder, or failed rule rejects the campaign; no value is inferred.

The global execution order is exactly `global_order` 1 through 30: all twelve
`core` rows first, followed by all eighteen `practical` rows. `record_id` and
`warmup_id` are immutable and globally unique. File enumeration order,
creation time, and lexical path order never determine experimental order.

## Fixed placement and direct route

Every client pod runs on Control Plane host
`00000000-0000-0000-0000-ac1f6bc7c432`. Every storage-application pod runs on
A100 host `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. The user identifies these
hosts as connected by the same-rack 100-gigabit-per-second top-of-rack fabric.

Before the first warm-up, the opening gate replaces the PodIP, port, route
output, and host master placeholders in `PRE-REGISTRATION.md` with observed
values. The raw artifacts accept only literal observed values; a placeholder
is invalid.

The client directly addresses the A100 storage-application PodIP for both S3
and Result Return. A Kubernetes Service, proxy, ingress, load balancer, SNAT,
or DNAT is forbidden. The client-observed peer address must equal the storage
PodIP, and the server-observed peer address must equal the client PodIP.

Two network identities have different roles:

- `eth0` in the client pod network namespace is the only counter interface.
  Its receive and transmit counters define traffic totals and bandwidth.
- the Control Plane host route-output interface and its exact 100-gigabit
  master interface are route-mapping evidence. Their counters are not added to
  the result, and the pod `eth0` is not labeled as the physical 100-gigabit
  interface.

The route evidence records the client and storage PodIPs, Control Plane route
output, the output-to-master mapping, the exact master-interface identity and
100,000,000,000-bit-per-second link rate, and the observations establishing no
SNAT or DNAT. Every timed record refers to this frozen evidence.

## Warm-up evidence

Each timed row has one same-path warm-up with the `warmup_id` in
`RUN-SHEET.csv`. The warm-up is not a timed observation and never enters a
statistic. It must:

1. use the same path, plan, fixed hosts, direct PodIP endpoints, and operation
   controls as its timed row;
2. run in a process instance distinct from the timed process;
3. verify the registered plan and return the canonical scalar;
4. exit successfully and produce an atomically completed warm-up JSON object;
5. complete immediately before the timed process starts, with no intervening
   query or workload.

The final warm-up JSON filename is `warmup/<warmup_id>.json`. The timed raw
record includes the same `warmup_id`, the warm-up process-instance identity,
its own distinct process-instance identity, the two monotonic ordering
timestamps, and explicit same-path, same-endpoint, no-intervening-workload,
and scalar-equality admission fields.

If warm-up evidence fails, the timed process does not start. If a timed process
has already started without admissible warm-up evidence, the campaign is
rejected and the row is not repeated.

## Plan and measurement boundary

The fresh timed client process obtains and verifies the common Iceberg plan
before measurement. Verification covers the frozen snapshot, schema,
partition specification, planned-file list, projected columns, query
parameters, and expected ordered storage-input ranges.

The start tuple is captured immediately after common-plan verification
completes. The assigned path starts without replanning. The end tuple is
captured at the first instant the complete canonical scalar arrives at the
client. Scalar and control validation after arrival is outside the boundary.
Thus, elapsed time is precisely:

`end.monotonic_ns - start.monotonic_ns`

Both endpoints and every interior sample use `CLOCK_MONOTONIC`, integer
nanoseconds, and the receive and transmit integer-byte counters of client-pod
`eth0`. The first sample is byte-for-byte the start tuple; the last sample is
byte-for-byte the end tuple.

## B/C operation identity

For B and C, `operation` contains the logical operation, result type, query
parameters, projection, predicate, aggregate, and ordered storage-input
submission sequence. Each range entry is exactly:

`(ordinal, file, offset_bytes, length_bytes)`

The B and C `operation` objects must be deeply equal after removing only
`max_in_flight_depth`. Its value is 1 for B and 8 for C. No other operation
field, operation order, endpoint, result representation, or transport control
may differ.

Both paths submit the exact same ordinal sequence. B waits for each completion
before submitting the next ordinal; C permits at most eight operations in
flight. The observed completion order is stored separately under
`observation.completion_order`; it may differ and is never used as the
submission order. It must be a permutation of the submitted ordinals without
loss or duplication.

## Sample validity

Samples obey all of the following rules:

- sequence numbers are the integers 0 through `N - 1` with no gap or
  duplicate;
- monotonic timestamps increase strictly;
- receive and transmit counters are nondecreasing unsigned integer bytes;
- the target interior period is 100,000,000 nanoseconds;
- every consecutive timestamp gap is positive and no greater than
  250,000,000 nanoseconds;
- the final, potentially shorter interval ends exactly at scalar arrival;
- a record contains no unrelated flow on client-pod `eth0`;
- a counter reset, wrap, missing tuple, process restart, interface change, or
  path change is invalid.

Exact receive, transmit, and total traffic are:

- `rx_delta_bytes = end.rx_bytes - start.rx_bytes`;
- `tx_delta_bytes = end.tx_bytes - start.tx_bytes`;
- `traffic_bytes = rx_delta_bytes + tx_delta_bytes`.

Every stored derived field must equal its exact reconstruction from the raw
tuples. Numerical integration of bandwidth samples never replaces boundary
counter subtraction.

## Units and bandwidth trace

Raw timestamps are integer nanoseconds and raw counters are integer bytes.
Seconds are nanoseconds divided by `10^9`. Gigabits per second use decimal
gigabits: consecutive bidirectional counter growth multiplied by eight,
divided by the actual interval in seconds and by `10^9`. Gibibytes, when
shown, are bytes divided by `2^30`.

Each record is shifted so its start timestamp is elapsed zero. Consecutive
sample tuples define a piecewise-constant rate on their actual interval. Plot
bins have boundary-relative edges 0, 0.1, 0.2 seconds, and so on. A bin is the
overlap-duration-weighted mean of interval rates. After a record completes,
zero rate is assigned through the next bin edge and through the longest
practical record. The main figure averages the six practical traces for each
path; core samples never enter it.

No raw value or intermediate statistic is rounded. Publication formatting
uses round-to-nearest, ties-to-even:

- elapsed seconds and gibibytes: three decimal places;
- bandwidth: two decimal places;
- percentage reductions: one decimal percentage point;
- confidence-interval endpoints: the same precision as their estimate.

## Record admission

A completed timed record is `raw/<record_id>.json`. It contains
`complete`, `admitted`, and `admission_failures` in addition to all required
identity, placement, route, warm-up, plan, operation, observation,
measurement, result, and round-reference fields.

`complete` is true only after the process has terminated and every required
field is present. `admitted` is true if and only if every
`admission_checks` value is true. `admission_failures` is empty if and only if
`admitted` is true; otherwise it contains the failed check names. A completed
but inadmissible record remains evidence and rejects the campaign. It is never
deleted, repaired, or replaced.

The record's `round` object identifies the active round and its ledger. The
ledger must have opened before the warm-up or timed action, and its cumulative
charged time at record completion must be recorded. Final campaign admission
is deferred until the round ledger is closed and shown to remain within 3,600
seconds.

## Atomic file publication

Warm-up, timed-record, and campaign-admission JSON objects use the same
publication rule:

1. write the entire object to a same-directory filename ending in `.partial`;
2. validate it against `RAW-RECORD-SCHEMA.csv` and this contract;
3. set its final `complete` and admission fields;
4. flush, close, and atomically rename it to its final `.json` filename.

Readers ignore `.partial` files. A final JSON file is immutable. Appending,
in-place correction, a second final file for the same identifier, or a final
file with `complete=false` is invalid. An invalid completed object is retained
with `admitted=false`.

## All-round ledger evidence

After all active work ends, one atomic `CAMPAIGN-ADMISSION.json` enumerates
every experiment-active round, including preparation, deployment, workload
launch, background handoff, polling, collection, debugging, analysis,
reproduction, and result binding. A round with no timed record is still
required.

For every round, the object records the round identifier, ledger path, UTC and
monotonic start and end, coding seconds, active-experiment seconds, total
charged seconds, whether it stayed within 3,600 seconds, whether a background
workload was handed off, and whether result access was correctly deferred to a
later round. The ordered round list must cover every campaign ledger exactly
once.

The same campaign object enumerates the thirty `record_id` values in
`global_order`, their raw filenames, and their per-record completion and
admission states. Campaign `admitted` is true only if:

- its own object is complete and atomic;
- the run sheet has exactly thirty unique rows in global order 1 through 30;
- every listed warm-up and timed record is atomically complete and admitted;
- every campaign ledger is present exactly once and satisfies the round
  contract;
- all fixed-host, direct-route, plan, scalar, sample, B/C identity, traffic
  guard, and pre-registered statistical gates pass.

No raw result may enter analysis or the manuscript unless
`CAMPAIGN-ADMISSION.json` is atomically complete and admitted.

## Analysis order

Analysis joins by `record_id`, verifies every row against `RUN-SHEET.csv`, and
sorts by integer `global_order`. Core B/C pairs are formed only within the same
core cycle. Practical A/B/C pairs are formed only within the same practical
cycle. Each six-element condition or paired-difference vector is ordered by
increasing cycle.

All means, sample standard deviations with `ddof=1`, Student confidence
intervals, exact sign-flip probabilities, traffic guards, and reductions are
computed from unrounded values under `PRE-REGISTRATION.md`. No observation is
removed, imputed, winsorized, reordered, shared between core and practical
experiments, or substituted. A missing, duplicate, extra, or inadmissible
record rejects the whole campaign.
