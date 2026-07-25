# INDIS26 Iceberg/Parquet Network-Acceleration Pre-registration

## Status and scope

Revision `r10` is registered before creation of its namespace, volume,
dataset, experiment pods, opening oracle, warm-up, or timed query. It is an
independent confirmatory network-performance campaign. No record, result,
snapshot, volume, or frozen control from an earlier campaign enters this
campaign.

The preceding `r09` campaign jointly required a practical network-acceleration
decision and a separate serial-to-batch scheduling decision. Its practical
traffic and elapsed-time decisions passed, but its scheduling decision did
not; its analyzer therefore published no result artifact. Revision `r10`
does not repeat, extend, replace, pool, or reinterpret those observations. It
registers the narrower question required by the paper: whether Connected's
Wasm and eDMA data operation offloading accelerates a practical
Iceberg/Parquet query across the client link. It makes no serial-to-batch
scheduling claim.

Guideline item 46 is excluded by the user's directive. All implementation
artifacts remain under `contrib/`. Every Kubernetes command uses only
`/home/h/.kube/config` and the explicit `mobilex` context.

## Source question and hypothesis

Connectable Data Lake is the Ops-centric base and
infrastructure-provisioning layer. It provisions Data Ponds, datasets, and
physical storage space and performs physical and logical orchestration.
Connected Data Lake is the Dev-centric programmable layer. A Dev-supplied
Wasm storage application executes a data operation within a storage node,
eDMA connects the application to an asynchronous host input/output backend,
and Result Return sends the processed result to the client. The two layers
operate independently but form a complementary relationship.

Connected calls raw retrieval followed by client execution
`compute-pulls-data` and calls execution within the storage node `data
operation offloading`. Connected demonstrates network-transfer and end-to-end
improvement for a complex log-filtering workload. It also identifies Apache
Iceberg with SQL support as a dataset-provisioning example. Separately, its
future work calls for integrating WebAssembly-based offloading with mainstream
data catalogs and governance ecosystems and for eDMA expansion in
disaggregated environments. This campaign carries its demonstrated data
operation offloading path into its Iceberg provisioning example and evaluates
the resulting query across the client--storage network.

The registered hypothesis is:

> For one projection- and pruning-enabled Iceberg/Parquet analytical
> operation, Wasm+eDMA data operation offloading reduces both bidirectional
> client-link traffic and end-to-end elapsed time relative to a DataFusion
> compute-pulls-data path while returning the same typed scalar from the same
> newly provisioned dataset.

The joint reduction in traffic and elapsed time is the sole confirmatory
performance decision. Client-link bandwidth over query time is the main
visual response.

## Practical data-lake stack

- Table: one newly materialized immutable Apache Iceberg format-version-2
  snapshot with the unpartitioned partition specification and no sort order.
- Data files: Parquet with Snappy compression, 512-mebibyte target files and
  128-mebibyte row groups.
- Conventional engine: Apache DataFusion through the official Iceberg
  integration.
- Data: TPC-H 3.0.1 LINEITEM at scale factor 100.
- Materialization order: generate LINEITEM as exactly 50 deterministic parts,
  enumerate their relative paths in ascending lexical order, write them to the
  new volume, and append the same ascending list to the unpartitioned Iceberg
  snapshot. No data rewrite, compaction, clustering, or post-generation sort is
  permitted.
- Storage: one new 256-gibibyte `ceph-filesystem` PersistentVolumeClaim. A
  POSIX-backed S3 interface on the storage pod exposes the provisioned files.
- Operation path: one Wasm storage application using Connected's eDMA
  interface with the asynchronous input/output backend and maximum in-flight
  depth eight. Depth is fixed for every offloading record and is not itself a
  treatment or claimed result.

The analytical client is fixed to Control Plane node
`00000000-0000-0000-0000-ac1f6bc7c432`. The storage application, S3 endpoint,
and new volume are fixed to A100 node
`2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. The nodes are connected through the
user-admitted same-rack 100-gigabit-per-second top-of-rack fabric. Desktop
nodes are ineligible. The analytical client never mounts the volume.

The namespace is `indis26-lakehouse-q6-20260725-r10`; the claim is
`iceberg-q6-sf100-r10`. The namespace and claim must not exist before
creation. Only the storage pod may mount the claim during measurement. No
existing dataset, snapshot, namespace, claim, or experiment pod is reused.

Before the first warm-up, the compatible analytical stack, operating systems,
kernels, processors, memory capacities, exact pod and node identities, direct
PodIP endpoints, route, client counter interface and ifindex, link rate,
effective path maximum transmission unit, HTTP and TCP settings, congestion
control, Iceberg snapshot and plan, Parquet layout, query definition, expected
scalar, and source identities are frozen. Driver and firmware identifiers are
excluded. No frozen identity may change during measurement.

## Fixed operation

The operation uses the filtering, projection, and scalar-aggregation structure
of TPC-H Query 6. It is not reported as a complete TPC-H benchmark.

- `1994-01-01 <= shipdate < 1995-01-01`
- `0.05 <= discount <= 0.07`
- `quantity < 24`
- projected values: `extendedprice` and `discount`
- aggregate: exact sum of `extendedprice * discount`
- result: one `DECIMAL(38,4)` scalar represented by a signed scale-four integer

The expected signed scale-four integer is registered now, before resource
creation, as `123304268884637`. It is the deterministic TPC-H scale-factor-100
Query-6 reference result under the predicates above. The opening oracle cannot
derive, replace, or repair this value from either measured path; both of its
non-measured path executions must match the registered literal.

Every timed path invokes the same Iceberg metadata and planning path inside
the measurement boundary. The unpartitioned Iceberg plan contains the complete
ascending 50-file set as whole-file scan tasks. DataFusion applies projected
column reads and predicate-based Parquet row-group pruning from file metadata;
no Iceberg partition pruning or sort-order pruning exists. The plan must contain
the same ordered Parquet file set, projection, predicates, and whole-file scan
tasks. The offloading path
must consume the exact frozen ordered storage-input range sequence and return
the frozen scalar.

## Experimental paths

- `A-compute-pulls-data`: DataFusion obtains the Iceberg plan, reads the
  projected and pruned Parquet input through the direct S3 endpoint across the
  client link, and completes the filter and aggregate at the client.
- `C-wasm-edma`: after the client obtains the same Iceberg plan, it submits
  the operation through Result Return. The Dev-supplied Wasm application
  consumes the exact frozen storage-input range sequence through eDMA with up
  to eight reads in flight, completes the filter and aggregate in the storage
  node, and returns the scalar.

The two paths use the same dataset, query, plan, projected columns, predicates,
scalar semantics, client, storage node, direct route, and measurement
boundary. Their planned file set and scalar must match exactly. The path is
the sole treatment.

## Schedule

`RUN-SHEET.csv` fixes twelve timed records in six paired cycles. Cycles 1, 3,
and 5 run A then C. Cycles 2, 4, and 6 run C then A. Each path therefore occurs
three times in each ordinal position. Rows execute once in increasing
`global_order`; none may be added, removed, replaced, reordered, or repeated.

One unrecorded same-path warm-up immediately precedes each timed record. The
warm-up and timed record run in distinct fresh client processes. Atomic warm-up
evidence must identify the corresponding record, verified plan, endpoints,
successful scalar, and completion before the timed process begins. No
intervening workload is permitted.

## Measurement boundary and network evidence

Immediately before FileIO creation, Iceberg metadata loading, planning, and
physical-plan preparation, the fresh timed process records a monotonic start
timestamp and receive/transmit byte counters from the frozen client-pod
interface. Inside the boundary it constructs and verifies the common plan and
executes the assigned path. When the complete typed scalar arrives, it records
the monotonic end timestamp and the same counters.

End-to-end elapsed time is end timestamp minus start timestamp. Transferred
traffic is the receive-counter increase plus the transmit-counter increase.
Interior counter samples target 100-millisecond spacing; sequence numbers and
timestamps increase strictly, counters never decrease, and no gap may exceed
250 milliseconds. Exact traffic comes from boundary counters.

A continuous packet guard covers every warm-up and timed boundary on the exact
client-pod interface. IPv6 is disabled. Each frame is accounted exactly once.
Kernel drops, timestamp errors, boundary ambiguity, malformed or fragmented
traffic, unregistered peers, and unrelated flows must all be zero. Path A
permits and observes only its direct S3 flow. Path C permits and observes only
the direct S3 planning and Result Return flows. Neither path may use a Service,
proxy, ingress, load balancer, network address translation, or client volume
mount.

## Main bandwidth figure

Each timed record begins at elapsed time zero. Consecutive actual counter
samples define piecewise-constant bidirectional rates. Fixed plot bins have
edges at 0, 0.1, 0.2 seconds, and so on. A bin is the overlap-duration-weighted
mean of the actual interval rates. The rate is zero after record completion
through the longest record and the next fixed bin edge. The arithmetic mean of
six records forms one trace per path. Mean completion time is marked for each
path. Bandwidth uses decimal gigabits per second.

## Registered analysis and decision

Records are ordered by cycle. For cycle `i`:

- traffic difference: `traffic_A,i - traffic_C,i`;
- elapsed-time difference: `time_A,i - time_C,i`.

Each path and paired difference is summarized with the arithmetic mean and a
two-sided 95 percent Student confidence interval using sample standard
deviation with denominator five. The record is the condition-summary unit;
the complete paired cycle is the paired-decision unit.

For a six-element paired-difference vector `d`, the exact paired sign-flip
test enumerates all 64 sign assignments and includes ties. Its one-sided
probability is the fraction whose signed mean is at least the observed mean.
The registered null model treats the six cycle differences as independent and
symmetric about zero; sign exchangeability under that null supplies the exact
finite enumeration despite the fixed balanced execution order.
No normal approximation, outlier rule, deletion, imputation, winsorization,
or replacement is permitted.

Network acceleration is admitted only when all of the following hold:

1. every warm-up and timed path returns the exact frozen typed scalar;
2. every frozen plan, placement, route, packet, counter, resource, and
   environment invariant passes;
3. the six-element traffic-difference vector yields one exact one-sided
   probability below `0.025`; and
4. the six-element elapsed-time-difference vector yields one exact one-sided
   probability below `0.025`.

Items 3 and 4 form one intersection-union decision; neither is promoted as an
independent confirmatory claim. Reported reductions are
`1 - mean(traffic_C)/mean(traffic_A)` and
`1 - mean(time_C)/mean(time_A)`. All decisions use unrounded integers.
Publication formatting rounds elapsed seconds and gibibytes to three decimal
places, bandwidth to two decimal places, and reductions to one decimal
percentage point using round-to-nearest, ties-to-even.

## Fail-closed and publication rules

Any missing scheduled row, failed warm-up, scalar mismatch, plan drift,
resource reuse, identity drift, pod restart, migration, remount, counter
failure, packet-guard failure, unrelated flow, Service or address translation,
desktop placement, unlisted kubeconfig/context, round-policy violation, or
statistical-decision failure rejects the complete campaign. A rejected
campaign produces no manuscript value, figure, result sentence, or binding.

The evidence root is `evidence/final/`. Before the frozen configuration and
the first warm-up, one non-measured opening oracle executes both paths. It is
admitted only if it observes the exact permitted direct flows, zero kernel
drops, zero rejected or ambiguous packets, the same typed scalar from both
paths, the complete Iceberg plan, the exact ordered storage-input range
sequence, the fixed route, and the frozen pod identities. A failed opening
oracle rejects the campaign and no replacement may reuse its resources. The
admitted oracle must match the pre-registered scalar literal; it supplies only
the observed snapshot, plan, and ordered ranges to a frozen configuration
published once before the first warm-up. Timed and warm-up JSON plus their flow objects are
published atomically under that root. After record twelve, final resource and
environment observations bind zero restart, unchanged identities, unchanged
storage, storage-only volume mounting, and the analytical client clock domain.
A capture-admission object is published last. Analysis outputs are new files
and cannot overwrite existing bytes.

The background runner may continue beyond the launching round. The launching
round does not poll, collect, report, analyze, or bind it after handoff. Those
actions begin only after a later round opens and creates its mandatory backup.
Every round uses an independently recorded 3,600-second coding ceiling and a
120-second stop-new-work margin. Experiment runtime is exempt from the coding
charge. The final result is independently reconstructed from the frozen raw
evidence before manuscript binding.

## Resolved frozen identities

The admitted no-replacement opening and frozen configuration resolve the
analytical-client Pod IP as `10.48.27.98` and the storage Pod IP as
`10.48.87.25`. The direct S3 endpoint is `http://10.48.87.25:7070`, and the
direct Result Return endpoint is `http://10.48.87.25:9000`. The isolated
namespace is `indis26-lakehouse-q6-20260725-r10`, and the experiment-only claim
is `iceberg-q6-sf100-r10`. These resolved identities were frozen before the
first warm-up and remain bound to the original pre-registration.
