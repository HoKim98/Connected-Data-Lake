# INDIS26 Raw Evidence Contract

## Authority and scope

This contract governs the frozen oracle, opening/resource/environment
evidence, thirty timed records in `RUN-SHEET.csv`, their immediately preceding
warm-up and flow evidence, each listed pre-analysis capture-round ledger, and the final
capture-admission object. `RAW-RECORD-SCHEMA.csv` is the machine-readable
field dictionary. `PRE-REGISTRATION.md` governs the scientific design. A
conflict, missing field, placeholder, or failed rule rejects the campaign; no
value is inferred.

The global execution order is exactly `global_order` 1 through 30: all twelve
`core` rows first, followed by all eighteen `practical` rows. `record_id` and
`warmup_id` are immutable and globally unique. File enumeration order,
creation time, and lexical path order never determine experimental order.
Each timed record uses schema `indis26.raw-record.v2`.

## Immutable evidence root and frozen oracle

The analyzer's sole evidence root is the direct regular directory
`evidence/final/`. `FROZEN-CONFIG.json` and `CAPTURE-ADMISSION.json` are
direct regular files in that directory. `warmup/`, `raw/`, `flow/`, `rounds/`,
and `frozen/` are children of the same directory; there is no nested second
`final/` directory and no alternate runner evidence root.

Before the first warm-up, `FROZEN-CONFIG.json` is published exactly once with
schema `indis26.evidence-config.v1`. It is complete and admitted, has an empty
failure array, carries RFC3339 UTC and positive monotonic publication times,
and states that both the oracle and environment were frozen before the first
warm-up. Its exact bytes are immutable. The capture-admission object identifies
it by filename, repeats its publication monotonic time, and records its
lowercase 64-hex-character SHA-256.

The frozen oracle contains only campaign-invariant scientific and environment
controls: the expected scalar; exact placement, route, client-pod `eth0`, and
positive counter ifindex; common plan and
storage-input sequence; common operation; resource-isolation identities and
booleans; the 16-partition DataFusion and whole-data-file Iceberg scan-task
engine controls; and the exact environment identity map. A raw observation never
supplies or repairs an oracle value. All evidence paths in the frozen object
are safe, nonempty, placeholder-free paths relative to `evidence/final/`, and
resolve to nonempty regular files inside it.

The non-measured prefreeze oracle is a direct regular file inside `frozen/`.
`FROZEN-CONFIG.json` binds its exact relative filename, lowercase SHA-256,
record identity, start monotonic time, and
completion monotonic time. The publisher independently validates the oracle's
complete and admitted state, plan, exact storage-input sequence, expected
scalar, direct peers, and strict version-four S3-plus-Result-Return flow guard
before copying those controls into the frozen configuration. The oracle file
and frozen configuration are both immutable after publication.

Round identity and charge controls are not campaign-frozen. Every runner
invocation binds one already-open round ledger through the direct regular file
`rounds/<round_id>.json`, with schema `indis26.invocation-round.v1`. This
object records its monotonic boundaries in the analytical client's clock
domain. The listed capture ledger records its start and end in the controller's
monotonic clock domain. Their round identity, ledger path, coding ceiling, and
durations are jointly validated; absolute monotonic readings from the two
hosts are never compared. The immutable object is complete and admitted with
an empty failure array and
contains the round identifier, ledger path,
`ledger_opened_before_actions=true`, start monotonic time, stop-new-work time,
and hard-stop time. The frozen `round_policy` is exactly 3,600 coding seconds
with a 120-second stop-new-work margin, so those boundaries are respectively
start plus 3,480 and start plus 3,600 seconds.

Each raw record copies that invocation's round identifier and ledger path and
also records `rounds/<round_id>.json`, all three boundaries, the top-level
experiment-runner invocation time, the child process launch and completion
times, the child experiment runtime, and
`experiment_runtime_exempt_from_coding_charge=true`. The top-level invocation
must begin at or after round start and strictly before stop-new-work. Warm-up
and timed child processes begin no earlier than that invocation; their runtime
is experiment execution and may continue beyond the coding hard stop. Resuming
the fixed schedule in a later round binds the later ledger without changing
`FROZEN-CONFIG.json`.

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

The atomic `indis26.opening-gate.v1` object is complete and admitted before the
first warm-up. It has an empty failure array and
`resolved_before_first_warmup=true`; its client/storage PodIPs, direct S3 and
Result Return endpoints, route-output interface, master interface, and exact
link rate equal the frozen oracle and capture-admission object. Its
`service_used`, `snat_observed`, and `dnat_observed` values are false.
It records positive `observed_monotonic_ns`, client-pod `eth0`, and a positive
counter ifindex. `FROZEN-CONFIG.json` stores the same observation time and the
evidence-root-relative opening filename; that time is no later than frozen
publication.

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

The final warm-up JSON filename is `warmup/<warmup_id>.json`. Its schema is
`indis26.warmup.v3`. In addition to the verified plan, it records
`started_monotonic_ns`, the exact ordered expected range sequence, the full
common operation, the measured `eth0` interface and ifindex, and the warm-up
boundary, planning-start, verification-completion, and action-start timestamps,
plus the frozen engine controls. For B/C that operation includes the exact submitted
range sequence and registered depth; for A the submitted sequence is absent
and depth is null. The timed raw record includes the same `warmup_id`, the
warm-up process-instance identity,
its own distinct process-instance identity, the two monotonic ordering
timestamps, and explicit same-path, same-endpoint, no-intervening-workload,
and scalar-equality admission fields.

If warm-up evidence fails, the timed process does not start. If a timed process
has already started without admissible warm-up evidence, the campaign is
rejected and the row is not repeated.

## Plan and measurement boundary

The fresh timed client captures the start tuple immediately before the first
query-preparation action. FileIO creation, StaticTable construction, Iceberg
metadata loading and planning, range construction, DataFusion physical-plan
preparation, and assigned-path execution are all inside the measurement
boundary. No one-time query preparation is performed before the start tuple.

Plan verification covers the frozen snapshot, schema, partition
specification, planned-file list, projected columns, query parameters, exact
ordered storage-input ranges, and fixed execution controls. Its completion
timestamp is strictly greater than the start timestamp and strictly less than
the execution-start timestamp. Execution uses that verified physical plan
without replanning. The end tuple is captured at the first instant the complete
typed canonical scalar arrives at the client. Typed-scalar and control
validation after arrival is outside the boundary. Thus, elapsed time is
precisely:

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

All A/B/C paths preserve the same ordered range multiset. Multiset identity
counts duplicate occurrences; ordered identity additionally requires every
ordinal to carry the same file, `offset_bytes`, and `length_bytes`. The frozen
DataFusion execution concurrency is fixed at 16 partitions and Iceberg
scan-task granularity is fixed at one whole data file. These academic
experimental controls are deeply equal across paths, warm-ups, cycles, and all
thirty timed records. `FROZEN-CONFIG.json` stores
`engine.datafusion_partitions=16` and
`engine.iceberg_scan_task_granularity=whole-data-file`; each client observation
stores `partitions=16` and `iceberg_scan_task_granularity=whole-data-file`; and
the runner copies the exact frozen `engine` object into each warm-up and raw
record. They cannot be inferred from a measured path.

For B and C, the timed Result Return payload contains only its response schema,
record identity, and the canonical scalar. The read submission/completion
trace is fetched from the separate observer only after the scalar-arrival end
tuple. The warm-up and timed evidence each preserve
`result_return_scalar_only=true`, `trace_collected_after_boundary=true`, and a
trace-collection start timestamp strictly greater than their own boundary end.
Path A omits all three fields. This makes trace provenance auditable without
charging the trace bytes or retrieval time to Result Return.

Every timed raw result is a typed scalar. Equality requires the exact logical
type `DECIMAL(38,4)`, scale four, and signed scaled-integer value; each warm-up
preserves the same frozen signed scale-four value. The capture-admission
validator requires typed equality across all thirty timed records and
separately within each practical cycle's A/B/C triplet before analysis.

## Continuous packet-flow evidence

Every warm-up and timed process atomically publishes one
`indis26.flow-guard.v4` object before its warm-up or raw object. Its filename
is `flow/warmup-<warmup_id>.json` for a warm-up and
`flow/timed-<record_id>.json` for a timed record. A timed raw object names its
own flow file in `observation.unrelated_flow_evidence`; filenames and
identities cannot be exchanged.

The guard covers exactly the process boundary on client-pod `eth0` and the same
positive ifindex used for counters. Its capture source is exactly
`linux-af-packet-sock-raw-eth0`. The packet socket is inactive until its exact
interface bind, and every received frame carries one mandatory kernel
`CLOCK_REALTIME` timestamp. Each monotonic boundary is bound to a
monotonic--realtime--monotonic clock bracket no wider than 5,000,000
nanoseconds. The start and end realtime-minus-monotonic offset intervals must
intersect; a clock step makes them disjoint and invalidates the record. A frame whose timestamp intersects either
boundary uncertainty interval is ambiguous and rejects the guard.

The packet socket is sealed against further admission and rebound through a
nonzero-protocol synchronization barrier before its queue is drained. All
packet-statistics snapshots are accumulated. Their packet total equals the
receive total, their drop total is zero, and every received frame enters
exactly one of five disjoint classes: pre-window, in-window, post-window,
ambiguous-window, or timestamp-error. Timestamp errors are also partitioned
into missing, duplicate, malformed, and truncated-control counts. Admission
requires zero ambiguous frame and zero timestamp error. Pre-window and
post-window frames remain fully counted but do not enter the measurement-window
endpoint predicate.

Every in-window frame is classified exactly once as allowed IPv4 TCP transport,
registered non-application control, or rejected. Revision r09 has an empty
non-application-control allowlist. IPv6 is disabled in the exact client network
namespace before client execution, and the prefreeze oracle must admit only
nonfragmented IPv4 TCP between the exact client and storage peer. IPv6
transport, IPv4 UDP, fragments, malformed frames, unregistered EtherTypes or IP
protocols, client-IP mismatch, and TCP outside the path-typed endpoint set are
rejected when their kernel timestamp lies inside the measurement window.

The frozen allowed endpoint set is path typed. A contains exactly the direct S3
socket; B and C each contain exactly the direct S3 planning socket and direct
Result Return socket on the same storage PodIP. A must observe S3; B/C must
observe both frozen ports. Every observed flow is IPv4 TCP to a member of that
exact set, lies strictly between the two realtime uncertainty intervals, has
nondecreasing first/last kernel realtime timestamps, and has a positive packet
count. Any other in-window endpoint or missing required endpoint is fail closed.

Let `A` be the sum of `observed_flows[*].packet_count`, `C` the sum of
`non_application_control_by_type[*].count`, and `R` the sum of
`rejected_by_reason[*].count`. The guard serializes the same three category
totals. Admission requires `A` to equal
`allowed_ipv4_tcp_transport_packets`, `C` to equal
`non_application_control_packets`, `R` to equal `rejected_packets`, and
`A + C + R` to equal `in_window_packets`. Separately,
`in_window_packets + pre_window_packets + post_window_packets +
ambiguous_window_packets + timestamp_error_packets` equals both
`processed_packets` and `captured_packets`. The timestamp-error total equals
its four named subcounts. The two packet-classification breakdown arrays are
kind-sorted, duplicate-free, and contain only positive counts. In r09 the
control array is empty and `C=0`; an admitted object has an empty rejected array
and `R=0`.

An admitted guard is complete, has an empty failure array, has zero capture
drops, captures at least one packet, accounts for every captured packet across
the five window/timestamp classes, classifies exactly every in-window packet,
contains every required in-window flow, passes the independent clock, capture,
and packet-classification checks, and sets `no_unrelated_flow=true`. The allowed endpoint set is recomputed
from `FROZEN-CONFIG.json` during both initial and resumed validation; changing
the guard's set together with its observed flows cannot change the oracle.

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
ledger must have opened before the top-level experiment invocation. The record
preserves the invocation, child launch, and child completion clocks and the
exempt child runtime. Pre-analysis capture admission is deferred until the
corresponding capture ledger is closed and its coding charge is shown to remain
within 3,600 seconds.

## Final resource and environment evidence

After the last timed measurement ends, capture finalization runs inside the
analytical client and publishes one
`indis26.resource-final.v1` object and one
`indis26.environment-final.v1` object. Both are complete and admitted with
empty failure arrays. Each has a positive `observed_monotonic_ns` strictly
later than the thirtieth measurement end. These two publication observations
and every warm-up and timed boundary use the analytical client's
`CLOCK_MONOTONIC` domain. Controller-side round-ledger monotonic values remain
in their separate domain and are never compared with these nanosecond values.
The finalizer samples its client-clock observation only after it has consumed
the post-measurement controller observations from which the final resource and
environment identities are reconstructed.

The active namespace is exactly `indis26-lakehouse-q6-20260724-r09` and the
active PVC is exactly `iceberg-q6-sf100-r09`. The rejected-resource list is
exactly [`iceberg-q6-sf100-r03`, `iceberg-q6-sf100-r05`,
`iceberg-q6-sf100-r08`] in that order. No prior PVC is reused as the active PVC.
The resource object repeats this exact
rejected-resource list together with the frozen nodes, pod UIDs, namespace and
UID, active PVC and UID, PV name and UID, storage class, access mode, and byte
capacity. Both pod restart counts are zero. The PVC mount UID array contains
exactly the storage pod UID. Storage remained unchanged; neither pod restarted
or migrated; no remount occurred; only the storage pod mounted the PVC; and
the client had no volume mount.

The environment object repeats the exact frozen identity map and sets
`remained_fixed=true`. The capture-admission object points to these two files and
to the opening-gate object by evidence-root-relative path and repeats their
admitted state through its closed admission gates.

## Atomic file publication

Frozen-config, opening-gate, frozen support evidence, invocation-round,
flow-guard, warm-up, timed-record, final resource/environment, and
capture-admission objects use the same publication rule:

1. construct the entire object in memory, including its final `complete`,
   `admitted`, and `admission_failures` values, and validate it against
   `RAW-RECORD-SCHEMA.csv` and this contract;
2. exclusively create a same-directory filename ending in `.partial` and
   write the complete object once;
3. flush and synchronize the file, close it, atomically rename it to its final
   `.json` filename, and synchronize the parent directory; and
4. refuse publication if either the partial or final name already exists,
   except for the two final resource/environment support objects during an
   interrupted finalization retry.

Readers ignore `.partial` files. During an interrupted finalization retry only,
the finalizer reconstructs each resource/environment support object from the
current validated inputs. An existing support final or complete support partial
is reusable only when its canonical bytes are exactly equal to the reconstructed
object. An equal final is read back in full; an equal partial may be published
with the same no-replace rename. Any difference is a hard rejection, and no
existing byte is overwritten. `CAPTURE-ADMISSION.json` has no retry exception:
its partial or final name must be absent before finalization begins.

A final JSON file is immutable. Appending, in-place correction, a second final
file for the same identifier, or a final file with `complete=false` is invalid.
An invalid completed object is retained with `admitted=false`.

The writer uses exclusive creation for a new `.partial` name and Linux
`renameat2(RENAME_NOREPLACE)` for every final name, flushes and synchronizes the
complete file, renames within the same directory, and synchronizes that parent
directory. It never overwrites an existing final path. A warm-up object is
final before its timed process starts; a flow object is final before the
warm-up or raw object that depends on it; and `CAPTURE-ADMISSION.json` is the
last pre-analysis capture object published.

## Capture-round ledger evidence

Before analysis, one atomic `CAPTURE-ADMISSION.json` with schema
`indis26.capture-admission.v1` enumerates the exact capture rounds in the final
admitted lineage. A lineage round is a closed one-hour round whose output is
transitively bound by the active frozen configuration, admitted raw records, or
final resource/environment observations. Its phase records the final deployment
or observation of the experiment resources, collection of the fixed dataset,
resolution of the opening gate, publication of the frozen configuration,
execution of warm-ups or timed records, or collection of final resource and
environment evidence. A deployment-only lineage round is included even when no
timed raw record refers to it.

Rejected campaigns, rejected oracles, diagnostic observations, and preparatory
deployments are retained under their rejected evidence paths but do not enter
the final admitted lineage. A later exact deployment or dataset collection can
establish the admitted lineage after those attempts. Source-only preparation
and every later analysis, reproduction, result-binding, manuscript, and
PDF-validation round are also outside `capture_rounds` and must not appear in
this pre-analysis object.

For every `capture_rounds` item, the object records the round identifier,
ledger path, and an exact `phase`: `materialization`, `deployment`, `opening`,
`freeze`, `measurement`, or `final-capture-closure`. It also records UTC and
monotonic start and end, `coding_charge_seconds`, separately exempt
`exempt_experiment_runtime_seconds`, and
`coding_charge_within_3600_seconds=true`, whether a background workload was
handed off, and whether result access was correctly deferred to a later
capture round. Experiment runtime is never added to coding charge. Entries are
chronological and unique. The set of round IDs referenced by raw records equals
exactly the set of entries whose phase is `measurement`; every other permitted
phase may be unreferenced. No later ledger is discovered, inferred, or added
after the object becomes immutable. Complete task-round accounting belongs to
a separate pre-freeze session audit; the analyzer opens only the capture
ledgers explicitly listed here and never searches for future ledgers.

The same capture-admission object enumerates the thirty `record_id` values in
`global_order`, their raw filenames, and their per-record completion and
admission states. It also identifies `FROZEN-CONFIG.json`, its exact SHA-256
and publication monotonic time; records the resolved opening fields and final
opening evidence path, opening observation time, and client-pod `eth0`
ifindex; records the frozen namespace/PVC, exact rejected-resource list, and
final resource evidence path;
and records the final environment evidence path. Capture `admitted` is true
only if:

- its own object is complete and atomic;
- the run sheet has exactly thirty unique rows in global order 1 through 30;
- every listed flow guard, warm-up, and timed record is atomically complete
  and admitted, and every flow guard independently passes its version-four
  packet-classification identities with zero rejected packets;
- every listed capture-round ledger is closed, internally consistent, and has
  coding charge within 3,600 seconds;
- all fixed-host, direct-route, end-to-end boundary, plan, exact range,
  execution-control, sample, and B/C identity capture invariants pass;
- typed-scalar equality holds across all thirty records and independently
  across A/B/C within every practical triplet;
- the opening gate was resolved before the first warm-up and remained equal to
  the frozen route;
- resource isolation, the environment freeze, and the immutable frozen oracle
  match their final evidence; and
- no storage change, restart, migration, or remount occurred during capture.

`CAPTURE-ADMISSION.json` contains no predeclared statistical or traffic-ratio
decision. The analyzer is the first component to compute condition
means, the core traffic ratio, exact probabilities, confidence intervals,
reductions, and all statistical gates. No raw result may enter analysis unless
the capture-admission object is atomically complete and admitted; no result may
enter the manuscript unless the analyzer subsequently admits the registered
performance gates.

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
