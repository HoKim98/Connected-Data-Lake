# INDIS26 Lakehouse Offloading Pre-registration

## Status

Revision `r09` is registered before its namespace, volume, materialization,
opening oracle, warm-up, or timed query. The preceding r08 attempt is rejected
in full after its tenth warm-up exposed a hidden unclassified packet in the
version-two packet guard; none of its nine timed values can enter analysis or
the manuscript. Revision `r09` reissues the complete thirty-record schedule as
`RUN-SHEET-R09.csv` and requires a new namespace, new volume, new
materialization, new opening oracle, new version-four packet guard, and new
immutable freeze. The earlier r03, r05, and r08 volumes are rejected and never
reused. Every Kubernetes action uses
`/home/h/.kube/config` with the explicitly selected `mobilex` context.
Guideline item 46 is excluded for this paper by the user's explicit
2026-07-24 directive.

This record defines the scientific design while keeping the campaign
fail-closed. Implementation artifacts may be created only under `contrib/`.

## Source question

Connected Data Lake separates infrastructure management by Ops from data
processing logic supplied by Dev. Connectable is positioned as the Ops-centric
base and infrastructure-provisioning layer. Connected is the Dev-centric
programmable layer. The two layers operate independently but form a
complementary relationship.

Connected reports a performance dichotomy. Asynchronous input/output can mask
Wasm overhead when data transfer dominates, while compute-intensive filtering
retains sandbox overhead. Section IX-A states that static analysis or scheduling
should determine whether a task is limited by input/output or computing. It
separately calls for detailed follow-up experiments and runtime tuning of
CPU-intensive operations within Wasm. Connected also names Apache Iceberg with
SQL support for advanced analysis in its dataset-provisioning discussion,
although its experiments use log filtering and S3 operations.

The registered practical question is therefore:

> For one projection- and pruning-enabled Iceberg/Parquet analytical operation,
> does data operation offloading reduce client-link traffic and end-to-end
> elapsed time, and does a batch asynchronous eDMA schedule complete the same
> Wasm operation sooner than a serial schedule, while the Ops-provisioned
> physical storage space remains fixed?

Fusion, Skyhook, FlexPushdownDB, and Universal Predicate Pushdown establish the
adjacent Parquet-pushdown and storage-side-execution lines. This experiment
instead follows Connected's independent but complementary layer relation,
eDMA-mediated asynchronous input/output, and stated bottleneck-aware scheduling
direction. The batch size is this experiment's control. The primary result is
the complete network and end-to-end effect of a Dev-supplied operation while
the Ops-provisioned physical storage space remains fixed.

## Practical open-source stack

- Table: one immutable Apache Iceberg version-2 snapshot.
- Data files: Parquet with Snappy compression, 512-mebibyte target files,
  128-mebibyte row groups, and a recorded page-index state.
- Conventional engine: Apache DataFusion through the official Iceberg
  integration.
- Data: TPC-H 3.0.1 LINEITEM at scale factor 100.
- Storage: one newly created 256-gibibyte `ceph-filesystem`
  PersistentVolumeClaim, mounted only by the frozen storage-application pod.
  A POSIX-backed S3 interface on that pod exposes the provisioned files to the
  analytical client.
- Execution: Control Plane node
  `00000000-0000-0000-0000-ac1f6bc7c432` is the analytical client. A100 node
  `2faafb35-ff5c-03d8-1000-cb99fc9dfac0` hosts the provisioned volume, remote
  scan service, and storage-side operation.
- Placement: only exact hosts classified by the cluster as A100, A10, storage,
  or explicitly admitted same-rack Control Plane nodes are eligible. Every
  desktop node is ineligible.

The compatible measured stack is frozen before measurement: Apache Iceberg Rust
0.10.0, its official DataFusion integration 0.10.0, Apache DataFusion 53.1.0,
Apache Arrow and Parquet 58.1.0, Wasmtime 45.0.3, and VersityGW 1.4.1. The
provisioned environment is Kubernetes 1.34.3, Rook 1.19.0, and Ceph 19.2.1.
The source toolchain is Rust 1.98.0-nightly (2026-06-25). The client uses
Ubuntu 24.04 with Linux 6.14.0-35; the storage-application host uses Ubuntu
24.04.4 with Linux 6.17.0-35. All named analytical and orchestration components
use their recorded open-source licenses. No version may change after
performance becomes visible.

The client and storage processor models, memory capacities, measured
client-interface identity, link rate, route, effective path maximum
transmission unit, HTTP and TCP parameters, TLS state, and congestion-control
algorithms must also be frozen before measurement and remain unchanged
throughout the campaign. Network-driver and firmware identifiers are excluded.

The read-only `mobilex` inventory found one Ready A100 node, one Ready A10
node, four Ready storage nodes, and three Ready Control Plane nodes. Every
active experiment pod must use `nodeName` or required
scheduling against an exact permitted hostname, with no preferred rule or
fallback. The recorded measurement roles are Control Plane client
`00000000-0000-0000-0000-ac1f6bc7c432` and A100 storage-application host
`2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. The user records these roles as
connected through the same-rack 100-gigabit-per-second top-of-rack fabric. An
unconstrained pod, a pod
admitted to a desktop node, or a record whose node identity changes rejects the
campaign.

The fixed experimental route uses client pod UID
`ca47d009-97ec-421f-8008-a6a632c55a79` at `10.48.27.118` on
`00000000-0000-0000-0000-ac1f6bc7c432`, directly addressing storage pod UID
`478c9663-da97-4d73-baf2-ce30c2c6b900` at `10.48.87.40` on
`2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. The direct S3 endpoint is
`http://10.48.87.40:7070`; the direct Result Return endpoint is
`http://10.48.87.40:9000`. The client counter interface is `eth0` ifindex
320, and its route uses source `10.48.27.118` with effective path MTU 1450.
Neither endpoint uses a Kubernetes Service, proxy, ingress, load balancer, or
network address translation. No endpoint or PodIP from a rejected attempt is
eligible. The Control Plane host route-output and 100-gigabit master interface
are both `master` and the master MTU is 1500.

Read-only route and oracle evidence observed the client socket peer as the A100
PodIP and the server-observed peer as the client PodIP before the first
warm-up. The S3 readiness predicate reads the local listening socket and emits
no network flow. The peer observer canonicalizes IPv4-mapped socket-table
addresses before exact peer comparison. These observations are the no-DNAT and
no-SNAT admission evidence.

Traffic totals and bandwidth samples come only from `eth0` inside the client
pod network namespace. The host route-output interface and its exact
100-gigabit master interface are separate placement evidence that maps the pod
route to the user-specified same-rack fabric. The pod `eth0` counter interface
is not described as the physical 100-gigabit interface, and host-interface
counters do not enter the reported traffic total.

DataFusion retains every applicable Iceberg file-planning, Parquet projection,
file-pruning, and row-group-pruning optimization. A full-table or unpruned
transfer is inadmissible.

## Fixed operation

The operation is derived from the filtering, projection, and scalar aggregation
structure of TPC-H Query 6. It is not reported as a complete TPC-H benchmark.

- `1994-01-01 <= shipdate < 1995-01-01`
- `0.05 <= discount <= 0.07`
- `quantity < 24`
- projected values: `extendedprice` and `discount`
- aggregate: the exact sum of `extendedprice * discount`
- canonical result: one typed scalar whose logical type is `DECIMAL(38,4)`,
  represented by a signed scale-4 integer

Before timing, the Iceberg snapshot, schema, partition specification, Parquet
layout, query parameters, expected planned-file set, projected columns,
expected storage-input range sequence, and expected scalar are frozen. Every
timed path invokes the same Iceberg metadata and planning path inside the
measurement boundary. The observed plan must match the frozen plan after the
start tuple and before execution begins, and every path must produce the same
typed scalar.

## Frozen oracle and evidence topology

Before the first warm-up, one immutable `indis26.evidence-config.v1` object is
published as `evidence/final/FROZEN-CONFIG.json`. Its `complete`, `admitted`,
`frozen_before_first_warmup`, and
`environment.frozen_before_first_warmup` fields are true, and its admission
failure array is empty. The object records its RFC3339 UTC publication time
and positive `CLOCK_MONOTONIC` publication time. That monotonic time is
strictly earlier than every warm-up start. The expected canonical scaled
integer is frozen in this object rather than learned from a measured record.

The frozen object is the sole oracle for:

- exact client and storage node, pod name, pod UID, and PodIP identities;
- direct S3 and Result Return endpoints, host route-output and master
  interfaces, client-pod `eth0` and its positive ifindex, the
  100,000,000,000-bit-per-second link, and immutable route evidence;
- Iceberg snapshot, schema, partition specification, strictly ordered planned
  files, projected columns, query parameters, and the nonempty ordered
  `(ordinal, file, offset_bytes, length_bytes)` storage-input sequence;
- the identical ordered storage-range multiset, including every repeated
  occurrence and its exact file, offset, and length, together with fixed
  DataFusion execution concurrency of 16 partitions and Iceberg scan-task
  granularity of one whole data file;
- the common operation identifier, parameters, projection, predicate,
  aggregate, and canonical result type;
- the 3,600-second round policy, 120-second stop-new-work margin, and resolved
  opening-gate observation time and evidence path;
- new namespace, namespace UID, PersistentVolumeClaim, PVC UID, PV name, PV
  UID, storage class, access mode, exact requested capacity, mount isolation,
  rejected-resource non-reuse, and immutable resource evidence; and
- every registered software, operating-system, and kernel identity listed in
  the practical stack, with immutable environment evidence.

The opening-gate values in this document, the frozen oracle, and the atomic
`indis26.opening-gate.v1` evidence object agree field for field before the
first warm-up. `PRE-REGISTRATION.md` contains no unresolved opening-gate token
when measurement begins. The opening object
records literal client and storage PodIPs, direct endpoints, both host
interfaces, the exact link rate, `service_used=false`,
`snat_observed=false`, `dnat_observed=false`, and
`resolved_before_first_warmup=true`. It also records its positive observation
time, client-pod `eth0`, and the positive observed ifindex. The frozen oracle
names this evidence file and preserves the same observation time, which is no
later than frozen-oracle publication.

The single admitted evidence root is `evidence/final/`. Its topology is fixed:

```text
evidence/final/FROZEN-CONFIG.json
evidence/final/CAPTURE-ADMISSION.json
evidence/final/{opening_gate.evidence_file}
evidence/final/{resource_isolation.evidence_file}
evidence/final/{environment.evidence_file}
evidence/final/{capture_admission.opening_gate.final_evidence_file}
evidence/final/{capture_admission.resource_isolation.final_evidence_file}
evidence/final/{capture_admission.environment.final_evidence_file}
evidence/final/rounds/<round_id>.json
evidence/final/flow/warmup-<warmup_id>.json
evidence/final/flow/timed-<record_id>.json
evidence/final/warmup/<warmup_id>.json
evidence/final/raw/<record_id>.json
```

All JSON fields named as evidence files are nonempty, placeholder-free,
`evidence/final`-relative paths that resolve to nonempty regular files without
escaping that root; round `ledger_path` fields are instead campaign-root
relative. The raw and warm-up directories contain exactly the thirty
JSON filenames derived from `RUN-SHEET-R09.csv`; extra final JSON files in either
directory reject the campaign.

After the thirtieth scalar boundary, an analytical-client finalizer consumes
post-measurement controller observations and atomically publishes
`indis26.resource-final.v1` and `indis26.environment-final.v1` objects that
re-observe the frozen identities. Their positive monotonic publication times
use the same analytical-client `CLOCK_MONOTONIC` domain as the raw measurement
boundaries and are both later than the final timed measurement end. They are
not compared with controller-side round-ledger monotonic values. The resource
object also establishes zero client and storage
pod restarts, the exact pod UID mount set containing only the storage pod, no
migration or remount, unchanged storage, and no client volume mount. The
environment object establishes that the exact frozen identity map remained
fixed.

The pre-analysis `indis26.capture-admission.v1` object records the exact SHA-256 of
the bytes of `FROZEN-CONFIG.json`, its publication monotonic time, the three
final evidence paths, opening observation time and `eth0` ifindex, all thirty
record identities and raw paths in global order, and every closed
pre-analysis capture ledger exactly once in chronological order. Every
`capture_rounds` entry has one exact `phase` from `materialization`,
`deployment`, `opening`, `freeze`, `measurement`, or
`final-capture-closure`. The set of round IDs referenced by all raw records is
exactly the set whose phase is `measurement`; other capture phases may have no
raw record. Analysis, reproduction, result-binding, manuscript, and PDF-review
rounds are forbidden from this object. A separate pre-freeze session audit,
not the analyzer, accounts for complete task-round history without searching
future ledgers.
It is admissible only when the frozen-oracle, opening, resource, environment,
no-restart/migration/remount, scalar, operation, sample, flow, and capture-round
ledger gates are true. It contains no traffic-ratio or statistical decision;
the analyzer computes those gates for the first time.

Capture admission requires exact typed-scalar equality across all thirty
records and, independently, exact A/B/C typed-scalar equality within each of
the six practical triplets. Equality covers logical type, scale, and signed
scaled-integer value; string or numerically coerced equality is insufficient.

## Experimental paths

The run sheet uses these identifiers:

- `A-compute-pulls-data`: DataFusion obtains the registered Iceberg plan,
  reads the planned Parquet data across the client link, and executes the
  filter and aggregate at the client.
- `B-wasm-serial`: the Dev-supplied operation executes in storage-node Wasm
  after the client obtains the common Iceberg plan through the same direct S3
  planning endpoint and submits the registered operation to the direct Result
  Return endpoint. Every asynchronous eDMA read completes before the next read
  is submitted. Result Return sends only the final processed scalar.
- `C-wasm-batch`: the identical Wasm operation consumes the identical
  storage-input range sequence after the same planning step. It permits up to
  eight asynchronous eDMA reads in flight and associates every completion with
  its submitted ordinal. Result Return sends the identical scalar.

Paths B and C use the same Wasm application, eDMA and io_uring backend, query
semantics, ordered storage-input range sequence, result representation, result
transport, physical storage, client, and network route. For both paths, every
submitted read is recorded as the same ordered tuple
`(ordinal, file, offset_bytes, length_bytes)`. Submission order is identical;
observed completion order may differ. The operation record is field-for-field
identical after removing only `max_in_flight_depth`, whose frozen value is one
for B and eight for C. Completion order is an observation and is not an
operation field. The one-versus-eight setting is this experiment's frozen
control; it is not attributed to Connected.

All three paths preserve the identical ordered range multiset. Equality counts
every range occurrence and requires exact file identity, offset, and length in
the frozen ordinal order. DataFusion execution concurrency is fixed at 16
partitions and Iceberg scan-task granularity is fixed at one whole data file.
These academic experimental controls may not vary by path, cycle, warm-up, or
timed record. The frozen oracle records them under `engine`; every client
observation records `partitions=16` and
`iceberg_scan_task_granularity=whole-data-file`; and every warm-up and timed
raw object repeats the frozen `engine` object. Only B/C
`max_in_flight_depth` differs.

For B and C, the Result Return response inside the timed boundary contains
only the result schema, record identity, and canonical scalar. The storage
input submission/completion trace is collected through the observer control
path only after the scalar-arrival end tuple has been recorded. Each B/C raw
record therefore requires `result_return_scalar_only=true`,
`trace_collected_after_boundary=true`, and a trace-collection start time
strictly later than its measurement end. Path A has none of these three B/C
fields and has no submission or completion sequence.

The contrasts have fixed meanings:

- A to B: practical network and elapsed-time effect of serial storage-node data
  operation offloading.
- B to C: runtime-scheduling effect within the identical Wasm operation.
- A to C: joint network-traffic and end-to-end acceleration through the batch
  storage-node path.

The A-to-C joint traffic-and-time contrast is the primary network-performance
result. It uses only the eighteen records labeled `practical`. The B-to-C
completion-time contrast is the separate scheduling result and uses only the
twelve records labeled `core`. The descriptive A-to-B contrast reports the
serial storage-node path without assigning the complete difference to a single
workflow step. No record is shared between the two experiments, and no record
from one schedule may support the other schedule's decision.

## Resource isolation

- Namespace: `indis26-lakehouse-q6-20260724-r09`
- PersistentVolumeClaim: `iceberg-q6-sf100-r09`
- StorageClass and access: `ceph-filesystem`, 256 gibibytes, ReadWriteMany.
- No existing namespace, volume, snapshot, dataset, secret, or workload may be
  reused. The rejected-resource list records prior PVC
  `iceberg-q6-sf100-r03`, `iceberg-q6-sf100-r05`, and
  `iceberg-q6-sf100-r08`; none is ever the active PVC or reused.
- Only the frozen A100 storage-application pod mounts the new volume. The
  frozen Control Plane client obtains both conventional S3 ranges and Result
  Return responses through the same fixed, direct A100 PodIP and measured
  client link; it never mounts or otherwise accesses the volume directly.
- No experimental request may traverse a Kubernetes Service or any source- or
  destination-address translation. The direct PodIP endpoints and the Control
  Plane host-route-to-100G-master mapping must pass the opening gate before the
  first warm-up.
- The namespace is the only cleanup target.
- StorageClass, Ceph pools, existing PersistentVolumes, existing namespaces,
  and cluster-wide configuration must remain unchanged.

Read-only authorization confirmed that `/home/h/.kube/config`, with
`mobilex` selected explicitly, can create namespaces, PersistentVolumeClaims,
pods, jobs, and ConfigMaps. No other kubeconfig or context may be read or used.

## Schedule

The global order is the twelve core records followed by the eighteen practical
records, exactly as listed in `RUN-SHEET-R09.csv`. Every row has one immutable,
globally unique `record_id` and one unique `warmup_id`.

One untimed same-path warm-up immediately precedes each recorded query. The
warm-up and timed query execute in distinct client process instances. Before
the timed process starts, an atomic warm-up evidence object records its
`warmup_id`, path, process-instance identity, verified plan identity,
completion time, successful exit, canonical scalar, and fixed endpoints. The
timed record records a different process-instance identity, the same path and
endpoints, the matching warm-up identifier, and that no intervening workload
occurred. Missing, non-adjacent, failed, different-path, same-process, or
non-atomic warm-up evidence rejects the campaign.

The core experiment has six two-path cycles:

| Core cycle | Order |
|---:|:---|
| 1 | B, C |
| 2 | C, B |
| 3 | B, C |
| 4 | C, B |
| 5 | B, C |
| 6 | C, B |

Each core path appears three times in each ordinal position. Its twelve records
are the only evidence for the core counter-hypothesis and traffic guard.

The practical experiment contains every three-path permutation exactly once:

| Practical cycle | Order |
|---:|:---|
| 1 | A, B, C |
| 2 | B, C, A |
| 3 | C, A, B |
| 4 | C, B, A |
| 5 | A, C, B |
| 6 | B, A, C |

Each practical path appears twice in every ordinal position. Its eighteen
records are the only evidence for practical data operation offloading and the
complete network-performance result. Neither schedule may be reordered,
replaced, repeated, omitted, or extended after performance becomes visible.

## Measurement boundary

For each recorded query:

1. In the fresh timed client process, record one start-boundary tuple
   containing a monotonic timestamp and the receive and transmit byte counters
   of `eth0` immediately before the first query-preparation action: before
   FileIO creation, StaticTable construction, Iceberg metadata loading and
   planning, and DataFusion physical-plan preparation.
2. Inside the boundary, construct FileIO and StaticTable, load the registered
   Iceberg metadata, obtain the common plan, prepare the physical plan, and
   verify snapshot, files, projection, parameters, exact ordered ranges, and
   fixed execution controls against the frozen oracle.
3. Record plan-verification completion strictly after the start tuple and
   strictly before execution begins. Execute the assigned path without
   repeating or changing the verified plan.
4. At the first instant when the complete typed canonical scalar has arrived at the
   client, record one end-boundary tuple
   containing a monotonic timestamp and the same interface counters.
5. Validate the typed scalar and registered controls outside the boundary
   interval.

Definitions:

- end-to-end elapsed time is the complete query interval from immediately
  before FileIO/StaticTable/Iceberg metadata and planning preparation through
  final typed-scalar arrival, calculated as the end-tuple timestamp minus the
  start-tuple timestamp;
- transferred traffic is the receive-counter increase plus the
  transmit-counter increase between the two boundary tuples;
- client-link bandwidth in gigabits per second is each consecutive tuple's
  bidirectional byte-counter increase multiplied by eight and divided by the
  tuple timestamp difference in seconds and by $10^9$; interior tuples are
  sampled every nominal 100 milliseconds, and the two boundary tuples are
  mandatory endpoints;
- result equivalence is exact equality of logical type `DECIMAL(38,4)`, scale
  four, and signed scaled-integer value.

Every boundary and interior sample has a zero-based sequence number, a
`CLOCK_MONOTONIC` timestamp in integer nanoseconds, and receive and transmit
counters in integer bytes. The first sample is exactly the start tuple and the
last is exactly the end tuple. Sequence numbers increase by one, timestamps
increase strictly, and both counters are nondecreasing. Interior sampling has a
100,000,000-nanosecond target period. No consecutive timestamp gap may exceed
250,000,000 nanoseconds; the possibly shorter final interval ends exactly at
scalar arrival.

The dedicated client-pod `eth0` interface may carry no unrelated flow during a
record. Counter reset, wrap, a missing or duplicate sequence number, a sample
gap above the registered bound, or non-monotonic time or counters rejects the
campaign. Exact traffic comes from the experiment-boundary counters rather
than numerical integration of the plotted trace.

An independent continuous packet guard covers exactly the same start and end
boundaries for every warm-up and timed record. It captures `eth0` by its
positive ifindex using Linux AF_PACKET `SOCK_RAW`. Kernel realtime timestamps
are bound to each monotonic boundary by a dual-clock bracket. A drop-all seal
and nonzero-protocol rebind establish the final receive barrier before
cumulative packet statistics and the complete queue are reconciled.

Every received frame enters exactly one pre-window, in-window, post-window,
ambiguous-window, or timestamp-error class. The cumulative kernel packet count
equals the receive count. Kernel drops, boundary-ambiguous frames, missing or
duplicate timestamps, malformed timestamps, and truncated timestamp control
messages must all be zero. Pre-window and post-window frames remain accounted
but do not enter the measurement-window endpoint predicate. Every in-window
frame is classified exactly once as allowed IPv4 TCP transport, registered
non-application control, or rejected.
The pre-registered non-application-control allowlist is empty. IPv6 is
disabled in the exact client network namespace before the analytical client
starts, and the prefreeze oracle must observe only nonfragmented IPv4 TCP.
Path A
permits exactly the S3 socket and must observe it. Paths B and C permit exactly
two sockets on the frozen storage PodIP---the S3 planning socket and Result
Return socket---and must observe both. Every IPv6 transport, IPv4 UDP packet,
fragment, malformed frame, unregistered EtherType or IP protocol, client-IP
mismatch, and TCP endpoint outside the path-typed set is rejected. The capture
is admissible only when it is complete, captures at least one packet, accounts
for every received frame, classifies every in-window frame, observes the
required in-window TCP flows to the exact allowed endpoint set, and has zero
rejected packet. Window totals, timestamp-error totals, category totals, typed
breakdowns, and per-flow packet counts are serialized and independently
reproduced. Each version-four flow object is atomically published before its
corresponding warm-up or timed evidence; the timed raw record names
`flow/timed-<record_id>.json`.

## Main bandwidth figure

Each record starts at elapsed time zero. The 100-millisecond samples retain
their actual monotonic timestamps. A record is represented as a piecewise
constant rate on every actual counter-sample interval. Fixed boundary-relative
plot bins have edges at 0, 0.1, 0.2 seconds, and so on. The value of each plot
bin is the overlap-duration-weighted mean of the actual interval rates, with
zero rate assigned from completion to the next bin edge and through the
longest record. The arithmetic mean of the six practical records forms one
trace per path. Core records never enter the main figure. This overlap rule
preserves sampled traffic area, while the exact traffic values remain the
experiment-boundary totals. Mean practical completion time is marked for each
path.

All analysis uses unrounded integer nanoseconds and byte counters. Seconds are
nanoseconds divided by `10^9`; gigabits per second are decimal gigabits
(`10^9` bits), and gibibytes, when displayed, are bytes divided by `2^30`.
No raw value or intermediate statistic is rounded. Publication-only formatting
uses round-to-nearest, ties-to-even: elapsed seconds and gibibytes to three
decimal places, bandwidth to two decimal places, and reductions to one decimal
percentage point. Confidence-interval endpoints use the same displayed
precision as their estimate.

## Analysis

Records are read in increasing `global_order`. Core cycles are paired only
within their B/C cycle, and practical cycles are paired only within their
A/B/C cycle. The six path observations are then ordered by increasing cycle
before any condition mean, paired difference, interval, or exact probability
is computed. `record_id`, rather than filename enumeration or file creation
time, defines membership and order.

For practical cycle `i`, define:

- serial-offloading traffic difference:
  `traffic_practical_A,i - traffic_practical_B,i`;
- joint traffic difference:
  `traffic_practical_A,i - traffic_practical_C,i`;
- joint time difference:
  `time_practical_A,i - time_practical_C,i`.

For core cycle `i`, define:

- batch-scheduling time difference:
  `time_core_B,i - time_core_C,i`.

Each condition and paired difference is reported with its arithmetic mean and
two-sided 95% Student confidence interval
`mean +/- t_(0.975,5) * sample_SD(ddof=1) / sqrt(6)`. A condition summary uses
one recorded query as its unit. A paired decision uses one complete scheduling
cycle as its unit.

For a six-element paired-difference vector `d`, the test statistic is
`T(d) = mean(d)`. The exact paired sign-flip test enumerates every vector
`s` in `{-1,+1}^6` and reports the one-sided probability
`count[T(s * d) >= T(d)] / 64`; the comparison includes ties. The test uses the
pre-registered null model that independent cycle differences are symmetric
about zero. It is not called a randomization test because the six cycle orders
are fixed.

The complete acceleration claim is admitted only when:

1. all 30 canonical scalars are equal;
2. core B and core C have the same ordered
   `(ordinal, file, offset_bytes, length_bytes)` submission sequence,
   field-for-field operation request apart from `max_in_flight_depth`, and
   result payload, and
   `mean(traffic_core_C) / mean(traffic_core_B) <= 1.01`;
3. the core serial-to-batch elapsed-time difference has an exact one-sided
   probability below 0.05;
4. the practical A-to-C traffic difference has an exact one-sided probability
   below 0.025; and
5. the practical A-to-C elapsed-time difference has an exact one-sided
   probability below 0.025.

Items 4 and 5 form one intersection-union practical-acceleration gate: both
responses must pass, and neither is promoted as a separate confirmatory claim.
Item 3 is the separately declared scheduling decision. The descriptive A-to-B
offloading contrast is reported with its paired estimate and interval but is
not an additional directional test. The primary paper result is the joint
practical traffic-and-time decision in Items 4 and 5. The complete claim is
admitted only when that primary gate, the scheduling gate, invariants, and
traffic guard all pass.

Reported reductions are:

- complete traffic reduction:
  `1 - mean(traffic_practical_C) / mean(traffic_practical_A)`;
- complete time reduction:
  `1 - mean(time_practical_C) / mean(time_practical_A)`;
- serial offloading traffic reduction:
  `1 - mean(traffic_practical_B) / mean(traffic_practical_A)`;
- batch-scheduling time reduction:
  `1 - mean(time_core_C) / mean(time_core_B)`.

## Fail-closed rules

Any of the following rejects the complete campaign:

- any external opening gate or internal stack, source, or analysis freeze gate
  remains unsatisfied;
- any Kubernetes access uses a kubeconfig other than `/home/h/.kube/config`
  or a context other than `mobilex`;
- any workload is unconstrained, lands on a desktop node, or lands outside the
  frozen exact-host A100, A10, storage, and admitted Control Plane set;
- the namespace or volume is reused;
- the fixed snapshot, plan, query, range sequence, placement, route, or
  environment drifts;
- either direct endpoint remains an opening-gate placeholder, a Service or
  address translation is used, or the client-pod `eth0` route is not mapped to
  the frozen Control Plane 100-gigabit host master;
- `FROZEN-CONFIG.json` is absent, mutable, published after a warm-up, differs
  from its capture-admission-recorded SHA-256, or derives its expected scalar, plan,
  operation, route, resources, or environment from measured evidence;
- opening, frozen resource, frozen environment, final resource, or final
  environment evidence is absent, outside `evidence/final`, empty, non-atomic,
  inconsistent with the frozen identities, or observed at the wrong boundary;
- any timed record lacks an immediately preceding atomic same-path warm-up from
  a distinct process;
- B and C differ in any operation field other than
  `max_in_flight_depth`, or their ordered
  `(ordinal, file, offset_bytes, length_bytes)` submission sequences differ;
- a scalar differs;
- a counter or time validation fails;
- a warm-up or timed AF_PACKET guard is incomplete, drops or fails to process
  a captured packet, admits a rejected packet or unrelated peer flow, or does not
  overlap the registered boundary;
- a B/C Result Return contains more than the final scalar response, or its
  operation trace is collected at or before scalar arrival;
- a path restarts, migrates, remounts storage, or exits abnormally;
- either run-sheet order changes or any record is absent, duplicated, shared
  across experiments, or replaced;
- any round's coding, modification, and debugging charge exceeds 3,600 seconds,
  or new agent work starts at or after its stop-new-work boundary;
- a background result is collected, reported, analyzed, or bound before the
  next round;
- any pre-analysis capture round is missing from the atomic capture-admission
  object's typed `capture_rounds` ledger evidence;
- a raw JSON record is partial, non-atomic, incomplete, absent from
  `RUN-SHEET-R09.csv`, duplicated, or admitted despite a failed admission field.

No record is removed, imputed, winsorized, or replaced. An invalid campaign
creates no manuscript value, figure, result sentence, or performance claim. A
later attempt requires a new pre-registration revision, namespace, volume, and
complete 30-record schedule. Incomplete preparation at a compliant round
boundary is not a failed campaign and resumes only in a later round.

## One-hour coding round

Coding, modification, and debugging receive at most 3,600 seconds in each
round. A round ledger starts immediately before its earliest experiment-specific
code change, build, deployment repair, resource mutation, workload launch, or
debugging action. The coding charge excludes experiment runtime, manuscript
writing, and read-only evidence work. Incomplete coding stops safely and
resumes only under a new ledger in a later round.

At 3,480 coding-clock seconds no new agent action starts. The final 120 seconds
are reserved for a safe stop or a recorded handoff to an already launched
background workload. The top-level evidence-runner invocation must be spawned
before the stop-new-work boundary. Its internally sequenced warm-up and timed
processes are experiment runtime and may start or complete beyond the coding
hard stop.
Passive background execution is not agent work; manuscript writing proceeds
while it runs. The launching round performs no result polling, collection,
reporting, interpretation, analysis, or binding after handoff. Those actions
begin only after the next round opens and creates its pre-action backup. The
fixed schedule and fail-closed rules remain unchanged across round boundaries.

Campaign-frozen scientific controls remain immutable across those boundaries.
Their `round_policy` fixes the 3,600-second coding ceiling and 120-second
stop-new-work margin. Round identity is bound per runner invocation through one
immutable `indis26.invocation-round.v1` object at
`evidence/final/rounds/<round_id>.json`. It records the already-open round
identifier, campaign-relative ledger path, coding-clock start, stop-new-work
time at start plus 3,480 seconds, and coding hard-stop time at start plus 3,600
seconds. Every raw record copies that invocation evidence path and records the
top-level experiment invocation, child-process boundaries, experiment
completion, and exempt experiment runtime. Admission requires the top-level
invocation before the stop-new-work boundary; it does not require any internal
process or experiment completion before the coding hard stop. A later
invocation may resume only the next absent global-order prefix under a new
round binding; it cannot modify the frozen oracle, prior final evidence, or any
completed schedule row.

## Independent reproduction gate

A second analyst must reconstruct every traffic total, elapsed time, bandwidth
trace, scalar-equality decision, confidence interval, exact probability, and
reduction from the raw evidence. `RAW-RECORD-SCHEMA.csv` and
`RAW-RECORD-CONTRACT.md` govern the machine-readable evidence and atomic
capture-admission object. The analyzer consumes only that pre-analysis object,
computes the traffic and statistical gates for the first time, and only a
complete admitted analysis may instantiate the manuscript result bindings.
