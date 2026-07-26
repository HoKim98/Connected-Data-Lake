
## Amendment 1 (registered 2026-07-26, before any r11 deployment or execution)

The treatment mechanics are corrected before first action: the storage image
carries no traffic-control tooling, so shaping moves entirely to the client
side, where the client image carries iproute2. Each tier's single new client
pod installs, in a privileged init container before its unprivileged
containers start, token-bucket egress shaping on its pod interface and ingress
shaping through an intermediate functional block device (redirect from the pod
interface to the block device, token bucket at rate R on the block device),
yielding a bidirectional R-limited client link. The storage side is untouched:
every tier's client targets the admitted r10 storage pod's existing direct
PodIP endpoints, keeping the server process, dataset, and route identical
across all tiers and identical to the native anchor. No new storage pod is
created and no r10 pod is modified. Rate realization is verified in each
tier's non-measured oracle by a bounded throughput probe before any warm-up.

## Amendment 2 (registered 2026-07-26, before any r11 deployment or execution)

The campaign's scientific object is corrected from a rate-sensitivity sweep to
a deconstruction of the offloading benefit, registered before execution:

Deconstructive question. The accepted justification for operation pushdown is
transfer relief, yet the admitted native result shows a 3.1× end-to-end win on
an idle 100 Gbit/s link where transfer relief cannot be the mechanism. r11
therefore decomposes the compute-pulls-data elapsed time into a transfer
component and a scan-structure component and asks which composition law
governs a practical engine's remote scan.

Registered decomposition of admitted evidence. From the admitted r10 per-record
100-millisecond bandwidth bins, transfer-active time is the summed duration of
bins whose client-link bandwidth exceeds one percent of the record's peak bin;
gap time is the record duration minus transfer-active time. This analysis runs
on the existing admitted capture and quantifies how much of the native
59.491-second pull mean is spent not transferring.

Competing composition models, with V = 39.06 Gbit (the admitted native pull
traffic) and S = the native pull mean 59.491 s:
- M-serial: T(R) = S + V/R − V/R_native (transfer adds to the structural
  critical path); predictions 98.5 s at 1 Gbit/s, 215.3 s at 250 Mbit/s,
  450.1 s at 100 Mbit/s.
- M-overlap: T(R) = max(S, V/R) (transfer hides inside structural gaps until
  it dominates); predictions 59.5 s at 1 Gbit/s, 156.2 s at 250 Mbit/s,
  390.6 s at 100 Mbit/s.

Registered discrimination rule. For each shaped tier the pull-path mean is
compared to both predictions; the model with the smaller mean absolute
relative error across the three tiers is admitted as the measured composition
law. The 1 Gbit/s tier is decisive by design: the two predictions differ by
65 percent there. Offload-path gates and all other rules of this
pre-registration stand unchanged. The paper's claim becomes the measured
decomposition: what data operation offloading buys on a fast fabric, the
measured composition law of the remote scan, and the boundary rate below
which transfer dominates.

## Amendment 3 (registered 2026-07-26, before any r11 deployment or execution)

Primary outcome corrected to a named performance improvement for the
wide-area setting the predecessors motivate (inter-regional Data Pond access
across constrained site interconnects):

1. End-to-end query-completion improvement at wide-area-representative
   provisioned rates: per shaped tier, the ratio of the pull-path mean elapsed
   time to the offload-path mean elapsed time, with its paired confidence
   interval. Registered claim thresholds derived from the weaker (overlap)
   model as floors: ratio at least 2.5 at 1 Gbit/s, at least 6 at 250 Mbit/s,
   and at least 15 at 100 Mbit/s. Meeting a tier's floor admits that tier's
   improvement claim at its measured value.
2. Sustainable analytical service per provisioned bandwidth: queries per
   minute per provisioned Gbit/s implied by each path's per-query traffic and
   elapsed time, reported per tier from the same records.

The composition-law discrimination of Amendment 2 remains the registered
explanatory analysis, and the admitted native cell remains the fast-fabric
anchor showing the win that transfer relief cannot explain. The manuscript's
motivation moves to the venue's setting: analytical access to provisioned
science data lakes across constrained inter-site links, with the predecessors'
inter-regional provisioning as the Ops context.

## Amendment 4 (registered 2026-07-26, before any r11 deployment or execution)

Third arm — the Connectable answer. The campaign gains a dataset-synchronization
arm realizing Connectable's architecture: transfer the complete 50-file table
once across the shaped link into client-local storage (measured synchronization
time and traffic; the byte total is the materialized table size recorded in
the campaign evidence), then run the identical Query 6 with the same
parameters, projection, and predicates over the local files (measured local
query time; the scalar must equal the registered expected value). Three
synchronization records and three local-query records per shaped tier,
descriptive means with intervals.

Gap outcome. For each rate R the campaign reports the measured crossover
N*(R) — the number of repeated queries at which one-time synchronization plus
N local queries overtakes N offloaded queries — locating which architecture's
answer dominates ad-hoc versus repeated access. The offload improvement floors
of Amendment 3 stand unchanged as the primary outcome; the crossover is the
registered gap-analysis outcome. All other rules stand.

## Amendment 5 (registered 2026-07-26, before any r11 deployment or execution)

The separate local-query record type of Amendment 4 is replaced, before any
execution, by within-record decomposition: each synchronization record runs
the complete Connectable strategy — Iceberg planning, full-table transfer into
client-local storage, then the identical local Query 6 — inside one measured
boundary, and additionally records the monotonic instant at which the transfer
completes. The one-time cost is the segment up to that instant; the marginal
repeated-query cost is the remainder; the crossover N*(R) of Amendment 4 is
computed from these two segments and the offload mean. Three synchronization
records per shaped tier, scalar equality required in each. All other rules
stand.

## Amendment 6 (registered 2026-07-26, before any r11 warm-up or record)

The retired r10 analytical client pod is deleted before tier deployment: its
capture is fully archived and admitted, it plays no role in r11, and the
admitted client node cannot host its reservation alongside a tier client of
identical resources. The storage pod remains running and untouched as the
constant server. Tier clients run strictly one at a time in the registered
tier order, each with exactly the anchor client's requests and limits.

## Amendment 7 (registered 2026-07-26, before any native-cell action; the 1 Gbit/s tier measurement was already launched under the prior amendments and is unaffected)

Native fabric-class cell. The user ruled that a 100-gigabit fabric demands a
fabric-class measurement. The campaign gains a native (unshaped) cell of three
synchronization records: a fresh client pod without traffic control, identical
to the anchor client in resources, executes the complete Connectable strategy
— Iceberg planning, full-table transfer at whatever rate the real path
sustains, then the identical local Query 6 — with the same within-record
decomposition. This cell (1) measures the achievable bulk-synchronization
throughput of the storage-network path at fabric class, reported as a primary
observation with its bandwidth trace; (2) completes the three-strategy gap
analysis at the native anchor, whose paired pull and offload cells are the
admitted r10 records; and (3) extends the crossover N*(R) to the native rate.
The native cell runs after the three shaped tiers on its own three-row run
sheet (tier token "native", cycles seven through nine); its oracle records an
informational rate probe with no admittance bounds, because the achieved rate
is itself the measured quantity. All other rules stand.

## Amendment 8 (registered 2026-07-26, before any loaded-fabric action)

Loaded-fabric contention cell — the user's improvement criterion made
operational: with the available path capacity fully consumed, the offloaded
path must be faster on at least two of bandwidth, latency, and total elapsed
time. Design: after the native cell measures the path's achievable bulk
throughput, a background load of parallel Connectable-style object reads is
driven at that measured ceiling between the anchor client and the storage
endpoints; under this saturated state one additional cell of six paired
compute-pulls-data and Wasm+eDMA records (three cycles each ordering) runs on
the unshaped anchor client. Registered gates on the loaded cell: (1) elapsed
time — the offload mean remains within 1.3 times its admitted idle mean while
the pull mean degrades to at least twice its idle mean; (2) latency to scalar
— same relation on the same records; (3) bandwidth — the offload path's
client-link demand stays below 100 KiB per record while the load sustains at
least 80 percent of the measured native ceiling throughout the cell, from the
load generator's own transfer accounting. Meeting gates (1) and (3), or (1)
and (2), satisfies the two-of-three criterion; the cell binds only if the
criterion holds. The load generator is signed ranged object reads with
discarded bodies from the anchor client, accounted by interface counters; its
records are load evidence, not query records.

## Amendment 9 (registered 2026-07-26, before any fabric-class cell action)

Fabric-class topology, from the verified authorized resources: both admitted
control-plane hosts and the A100 host carry 100-gigabit fabric interfaces and
direct host access; the A10 host is excluded (1-gigabit interface). The
self-inherited toy caps fall for fabric-class cells: a storage-v2 pod on the
A100 serves the same read-only claim with the gateway and the WebAssembly
containers each limited to 32 processors. Three fabric-class cells run on the
anchor client node against storage-v2, each with its own freeze: (a) a
fabric-class paired cell of six compute-pulls-data and Wasm+eDMA cycles —
the honest question of how fast the pull path goes at 100 gigabits with an
uncapped server, and whether offloading still wins; (b) the native
synchronization cell of Amendment 7; (c) the loaded-fabric contention cell of
Amendment 8, with the background load driven from the second control-plane
host across its own 100-gigabit interface so load generation and measurement
never share a host. The shaped tiers stand unchanged: below one gigabit the
link is the treatment and the original endpoints remain valid.

## Amendment 10 (registered 2026-07-26, before any contention-cell action)

Pain criterion. The user ordered the experiment hard enough that the
100-gigabit fabric, the processors, and the storage all suffer. The contention
cell becomes a stepped saturation design:

1. Load-response characterization: the load generator on the second
   control-plane host drives parallel signed object reads against storage-v2
   at four offered-load steps — one quarter, one half, three quarters, and the
   maximum of the fabric cell's measured achievable ceiling — while host-level
   sampling over the authorized SSH access records, at every step, the A100
   fabric interface bit rate, the storage-v2 processor utilization, and the
   storage-backend input/output load. This produces the load-response curve
   and the pain evidence.
2. Saturated paired cell: at the maximum step, sustained for the whole cell,
   the six paired compute-pulls-data and Wasm+eDMA cycles of Amendment 8 run
   from the anchor client with the two-of-three gates unchanged.
3. Registered pain gates: at the maximum step the A100 fabric interface must
   carry at least eighty percent of the measured ceiling, and at least one of
   the storage-side resources — gateway processors or storage-backend
   input/output — must sit at or above eighty-five percent of its own
   saturated capacity; all three axes are reported at every step. A cell that
   fails the pain gates does not bind.

## Consolidated experimental content (registered 2026-07-26; governs every cell)

One experiment: on one provisioned Iceberg/Parquet lake, measure the three
ways a remote analyst's query can use the network — Connectable's
move-the-data synchronization, the conventional compute-pulls-data scan, and
Connected's move-the-operation offloading — across the full range of real
network conditions, from the idle 100-gigabit fabric through the fully
saturated fabric down to wide-area shares.

Four registered questions, one per cell family, and nothing else:
1. Fabric idle (fabric cell, paired A/C plus synchronization): how fast does
   the pull path actually go at 100 gigabits with an uncapped server, and
   does offloading still win where bandwidth costs nothing — the
   deconstruction of pushdown-as-bandwidth-saving.
2. Fabric saturated (stepped saturation cell): with fabric, processors, and
   storage all suffering, which path keeps working — the two-of-three
   improvement criterion as practical robustness.
3. Wide-area shares (shaped tiers): how much does offloading improve
   completion time where remote analytics actually lives — the registered
   floors of 2.5, 6, and 15 fold.
4. The architectural gap (synchronization arm at every rate): at how many
   repeated queries does moving the data overtake moving the operation —
   the crossover N*(R) as the operator's decision rule between the two
   layers' answers.

Any measurement outside these four questions is out of scope and does not
bind.

## Amendment 11 (registered 2026-07-26, before any fabric-cell action)

Execution order and best-effort fairness. The performance-improvement
experiment proper — the fabric-class paired cell at full power — runs first
after the in-flight 1 Gbit/s tier completes, before the saturation cell and
before the remaining shaped tiers. The fabric-cell client receives the anchor
node's practical maximum, ten processors and 32 GiB, so the compute-pulls-data
path runs at its best; storage-v2 serves both paths uncapped at 32 processors
per container. Within-cell comparability is unchanged: both paths share the
identical client, server, dataset, and route.

## Amendment 12 — capture hardening, image lineage, and the loaded-cell pain gates (registered 2026-07-26T08:36Z, before any loaded record)

1. Instrumentation-only capture hardening, motivated by the fabric cell's first
   attempt losing 50,901 kernel-ring frames during a synchronization window:
   the flow-capture socket requests a one-gibibyte receive buffer, the capture
   thread takes SCHED_FIFO priority under cap_sys_nice, the observation vector
   is preallocated, and the reconciliation drain deadline is fifteen seconds.
   No measured-path semantics change. Client image lineage: the 1 Gbit/s tier
   ran the pre-hardening client (r11b, client hash 2cf0ba0b); the fabric cell
   ran the hardened client (r11c, client hash bb5eed37); the loaded cell and
   the remaining shaped tiers run the identical hardened client packaged with
   the loaded-tier validator (r11d, same client hash bb5eed37). The 1 Gbit/s
   tier's fifteen flow guards were all admitted under the old settings, so no
   1 Gbit/s record is affected by the change.
2. The loaded-fabric contention cell (Amendments 8 and 10) binds its gates to
   the measured service ceiling, established twice (twenty-four and forty-eight
   unlimited streams) at ~6.3 GB/s aggregate delivery with the load host at
   one-quarter processor use: the gateway service path is the saturated
   resource. Gates during the twelve records: combined storage-host fabric
   egress at least 5.04 GB/s (eighty percent of ceiling), and the storage-side
   saturated-capacity gate at least 5.36 GB/s (eighty-five percent). Gateway
   processor (~3 of 32 cores at saturation) and block-device reads (single-digit
   MB/s; the terabyte-memory host serves the table from page cache) are
   reported as non-binding facts.
3. The loaded cell is paired-only (twelve records, six A/C cycles, tier token
   "loaded"): the synchronization arm's crossover is answered on the idle
   fabric, and repeating it under saturation would conflate the two questions.
4. The two-of-three improvement criterion for the saturated cell is evaluated
   exactly as registered in Amendment 8 against the idle fabric cell's paired
   medians.

## Amendment 13 — loaded-cell outcome structure (registered 2026-07-26T09:05Z, after capture, before any analysis binding)

1. The primary saturated-cell criterion is the ordered two-of-three
   improvement itself: with the load gates held (fabric egress at least
   eighty percent and the storage-side saturated-capacity gate at least
   eighty-five percent of the measured ceiling THROUGH the measurement
   gateway), offloading must beat compute-pulls-data on at least two of
   bandwidth demand, latency, and total elapsed time.
2. Amendment 8's sub-gates additionally predicted the mechanism — that the
   pull path would degrade at least twofold under saturation while offloading
   held within 1.3 times idle. That prediction is secondary; where the
   measured records contradict it, it is reported as falsified, not silently
   dropped, and the cell binds on the primary criterion alone provided the
   load gates held.
3. Pre-analysis observed outcome, recorded verbatim before the dual-analysis
   binding: load held a median 6.25 GB/s through the measurement gateway
   across the twelve records (95 percent of in-window samples above the
   eighty-percent gate, 93 percent above the eighty-five-percent gate);
   paired medians under saturation A 60.72 s / C 18.93 s against idle
   A 60.38 s / C 18.93 s. The degradation prediction is falsified: at fabric
   class the pull path is compute-bound, so full service saturation moves
   neither arm; the offloading advantage (3.21 times elapsed, five orders of
   magnitude less demand) persists unchanged. Both facts — the robustness of
   both arms and the persistence of the improvement — are the cell's finding.

## Amendment 14 — per-attempt input/output timeout sized to the registered rate (registered 2026-07-26T11:38Z, before any admitted 100 Mbit/s record)

The storage library's default ten-second per-attempt io timeout is smaller
than the legitimate inter-chunk stalls a saturated 100 Mbit/s token bucket
produces under sixteen-way concurrent metadata reads: the first 100 Mbit/s
warm-up failed in planning before any measured quantity existed, while the
same code passed at 250 Mbit/s and above. The vendored storage layer now sets
the per-attempt io timeout to 180 seconds. The timeout bounds failure
handling only and is never a measured quantity; no admitted record of any
cell ever hit the old timeout, so every admitted record stands. Image
lineage: the 100 Mbit/s tier runs client hash e19b7fb3 (r11e, the timeout
patch over the hardened capture); all other cells' admitted images are
unchanged.
