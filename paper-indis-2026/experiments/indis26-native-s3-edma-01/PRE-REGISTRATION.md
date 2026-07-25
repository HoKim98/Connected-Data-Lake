# Source-Locked Pre-registration

> **Retired.** Historical evidence only. This campaign cannot populate the
> active manuscript; see `RETIRED.md`.

## Source Question

Connected Data Lake Section IX-A states that io_uring effectively masks
WebAssembly execution overhead when the dominant cost is asynchronous data
transfer. Section IX-D states that its S3 evaluation lacks an equivalent
native-Rust S3 implementation and leaves a native-Rust S3 backend using the
same eDMA path as a target for follow-up evaluation. This experiment tests the
GET-bandwidth portion of that target against the masking interpretation. It
introduces no new mechanism and does not claim completion of the full S3
application programming interface comparison.

## Primary Question

When both execution forms use the same S3 operation, eDMA path, gateway,
client, provisioned storage, physical storage space, object state, network, and
concurrency, does native-Rust improve client-observed GET payload bandwidth at
16 MiB relative to WebAssembly? This is the largest object size in Connected's
reported 4--16 MiB convergence range and directly tests the missing same-eDMA
baseline under its masking interpretation.

## Conditions

- Execution condition: native-Rust S3 or WebAssembly S3.
- Storage placement: one newly provisioned, experiment-only Ceph RBD volume formatted as EXT4 and used sequentially by both conditions.
- I/O path: the same eDMA path in both conditions.
- Workload: S3 GET, matching Connected Section VIII.
- Object sizes: 4 KiB, 1 MiB, and 16 MiB, all drawn from Connected Section VIII.
- Concurrency: 20 threads, matching Connected Section VIII.
- Trial duration: 60 seconds, matching Connected Section VIII.
- Repetitions: five separately recorded trials per execution form and object size, arranged in five order-distributed scheduling cycles.
- Transport: HTTP/1.1 without TLS and without multipart transfer, matching Connected Section VIII.
- Network: the supplied 100 Gb/s Ethernet client-to-server path. Both active
  path members are Mellanox ConnectX-6 adapters using `mlx5_core` and firmware
  20.43.1014. The client uses an active-backup bond with a 9000-byte interface
  maximum transmission unit; the server uses an active-backup bond with a
  1500-byte interface maximum transmission unit, making 1500 bytes the
  effective path value.

The reduction from seven to three object sizes and from fifty to five repetitions is imposed by the per-round 3,600-second combined coding-and-experiment limit. Claims are restricted to the three measured sizes.

The frozen scheduling-cycle order is:

1. 4 KiB, 1 MiB, 16 MiB; native-Rust then WebAssembly at each size.
2. 4 KiB, 16 MiB, 1 MiB; WebAssembly then native-Rust at each size.
3. 1 MiB, 4 KiB, 16 MiB; native-Rust then WebAssembly at each size.
4. 1 MiB, 16 MiB, 4 KiB; WebAssembly then native-Rust at each size.
5. 16 MiB, 4 KiB, 1 MiB; native-Rust then WebAssembly at each size.

The order is frozen before any measurement.

Each nonoverlapping 60-second recorded cell is one experimental and analysis
unit. It has its own 10-second same-mode prime, measurement interval, terminal
record, and indexed GET analysis record. No cell shares a payload numerator or
time denominator with another cell. The scheduling-cycle identifier distributes
execution-form and object-size order only; it is not a statistical block,
matching key, repeated subject, or paired-comparison key. Following Connected's
independent-run analysis, the five native-Rust and five WebAssembly cells at
each size enter the registered independent-sample tests.

One fixed GET corpus is prepared once on the new PVC before recorded trials. Each recorded cell is preceded by a 10-second unrecorded GET prime using the same execution condition, corpus, and concurrency. The 60-second recorded GET begins immediately after the prime. This is a fixed warmed, repeated-read condition. It is not a cold-storage, cache-identical, physical-media, or replication-overhead experiment. Host-wide cache invalidation is prohibited because the supplied host runs other workloads.

## Outcomes

- Primary outcome: client-observed S3 GET payload bandwidth in Gb/s, defined as
  delivered GET payload divided by its record-local analysis interval. A cell is
  admitted only with successful responses, correct object lengths, zero request
  errors, and at least one completed GET. Distributed payload may include the
  portion of an operation crossing an analysis-segment boundary; it is not
  replaced by completed-operation count multiplied by object size.
- Primary comparison: native-Rust minus WebAssembly bandwidth at each object size, with relative improvement reported only when the native mean is larger.
- Core hypothesis condition: 16 MiB, the largest size in Connected's reported
  4--16 MiB convergence range. The 4 KiB and 1 MiB comparisons retain the
  smaller-size bandwidth context.
- No secondary performance outcome is admitted to the manuscript analysis.
- Storage placement is a fixed control, not an inferred performance result.
- Exact byte strings, digests, protocol frames, endpoint ledgers, implementation identifiers, and source-layout details are excluded from manuscript results.

## Statistical Decision

For each object size, report both conditions, a 95% confidence interval, the relative difference, Welch's two-sided t-test, and Cohen's d. Apply Bonferroni correction across the three primary size comparisons. The calculation threshold is strictly p < 0.05/3; 0.0167 is display-only. A two-sided Mann-Whitney U test is the robustness check with a strict p < 0.05 threshold. A size-specific performance improvement is accepted only if native-Rust has higher mean bandwidth, the corrected Welch test rejects equality, and the Mann-Whitney result has the native-Rust rank higher. The core hypothesis is accepted only when the 16 MiB comparison satisfies all three conditions. Decisions at 4 KiB and 1 MiB do not establish or refute the masking-boundary hypothesis.

A recorded cell fails if any of the following occurs: the prime does not complete; the benchmark is not configured for exactly 60 seconds and 20 concurrent operations; the benchmark exits abnormally or lacks its terminal record or GET analysis CSV; the GET analysis interval is outside 55.000--60.500 seconds; the analysis reports no completed GET, any request error, a non-success S3 response, or an object-length mismatch; the serving condition becomes unavailable or restarts; or the mounted volume reports an input/output, availability, or read-only error. Each trigger is recorded under one primary failure code and every additional observed code. A failed cell remains in the raw matrix and is never replaced. Any failed, missing, duplicated, imbalanced, or out-of-order cell makes the entire round unsuccessful. An unsuccessful round produces no inferential result, figure, manuscript binding, or improvement claim. A later attempt requires a new pre-registration and a new complete thirty-cell matrix.

### Frozen Computation

For recorded cell i, let P_i be the sum of the distributed `bytes` field over its GET-only Warp analysis segments and let T_i be the sum of their `duration_s` field. Every GET segment must identify the same single client host. The cell response is B_i = 8 P_i / (10^9 T_i) Gb/s. The segment error count must be zero. This calculation uses the record-local Warp analysis interval shared by the twenty request threads and does not substitute host-interface traffic for delivered S3 payload.

For each object size and execution form, n = 5, the arithmetic mean is the sum of B_i divided by n, and the sample variance uses denominator n - 1. The condition-wise 95% confidence interval is the arithmetic mean plus or minus t_(0.975,4) times the sample standard deviation divided by the square root of five; it is not truncated at zero. The signed relative difference is 100 times the native-Rust mean minus the WebAssembly mean, divided by the WebAssembly mean.

Welch's statistic is the difference of means divided by the square root of s_N^2/n_N + s_W^2/n_W. Its degrees of freedom use the Welch--Satterthwaite equation and its probability is two-sided. Cohen's signed d is the difference of means divided by the pooled sample standard deviation. The Mann--Whitney check uses average ranks for ties and the exact two-sided permutation distribution over all 252 assignments of five native-Rust labels among ten observations. Its direction is native-Rust only when the native-Rust mean rank is higher. Any non-finite input or zero denominator yields `Not accepted`, never acceptance.

All calculations and decisions use unrounded binary values. Bandwidth means and confidence limits are displayed to three decimal places, signed relative differences to one decimal place, Welch statistics and Cohen's d to two decimal places, degrees of freedom to one decimal place, and probabilities to four decimal places, using `<0.0001` only when applicable. Display rounding is nearest with halves away from zero. Plot coordinates retain six decimal places. Rounding cannot change a decision.

### Frozen Raw Records

`RAW-RECORD-SCHEMA.csv` fixes the column order, and
`RAW-RECORD-CONTRACT.md` fixes every schedule, success, and failure token.

The round record contains the round identifier, pre-registration revision, UTC and monotonic start and end, total charged seconds, source-freeze state, condition order, environment invariants, and cleanup state. Each of the thirty matrix rows contains exactly these fields: global cell index; scheduling-cycle identifier retained under the frozen field name `block` and within-cycle position; object-size label and exact payload size; execution form; prime status; configured duration and concurrency; GET analysis duration; completed GET count; distributed payload bytes; request-error count; S3 and object-length validation status; benchmark exit and terminal-record status; serving-condition restart count; volume-error count; primary and additional failure codes; and cell status.

The correspondingly indexed Warp analysis CSV and terminal record preserve the segment start and end, single-client-host identity, and benchmark diagnostics. They are experiment evidence, not additional manuscript outcomes.

The exact successful-row tokens are lower case: Boolean validations are `true`,
the process exit is `0`, restart and volume-error counts are `0`, both failure
code fields are `none`, and cell status is `success`. Exactly thirty `success`
cell records are required for analysis. No row is discarded, imputed,
winsorized, or replaced. Derived bandwidth is never accepted without its
payload and interval inputs.

## Main Figure

The main figure follows Connected Figure 14's bandwidth presentation: object size on the horizontal axis and client-observed GET payload bandwidth on the vertical axis, with native-Rust and WebAssembly series, 95% confidence intervals, and percentage annotations. It contains no byte totals.

## Isolation and Cleanup

The Kubernetes namespace is `indis26-connected-fw-20260723-r01`. The PVC is `fixed-ceph-dataset`. No existing PVC may be mounted or inspected by the experiment. Both execution conditions use the same new volume sequentially. Cleanup is restricted to the new namespace; no StorageClass, Ceph pool, existing PersistentVolume, or existing namespace may be changed or deleted.

## Round Gate

The experimental round begins only after a user-authorized Kubernetes context can create the isolated namespace and PVC and after the exact source patch, if needed, is frozen. Its timer starts immediately before the earliest round-specific source change, build, namespace or volume mutation, deployment, corpus preparation, prime, or measurement. The namespace and PVC do not exist before this timer starts. Read-only authorization checks do not start it. Start and end are recorded in UTC and with one monotonic clock. The timer cannot pause; waits and recovery remain charged. It ends only after workloads stop, raw records are collected, the thirty-cell completeness check and registered analysis finish, and cleanup of the new namespace is requested.

Source modification, build, namespace and PVC preparation, deployment, trial execution, collection, validation, and cleanup together may not exceed 3,600 seconds. At 3,480 seconds no new trial or analysis step begins and the remaining 120 seconds are reserved for safe stop and collection. At 3,600 seconds all charged activity stops.

The fixed time allocation is 600 seconds for PVC preparation, build, launch, and path verification; 300 seconds for one-time corpus preparation; 2,100 seconds for 30 cells of 10-second prime plus 60-second recording; 300 seconds for sequential condition transitions and PVC checks; 180 seconds for completeness, statistics, and the main figure; and a 120-second stop buffer. If setup exceeds 600 seconds or corpus preparation exceeds 300 seconds, the round stops without reducing repetitions, prime duration, or recorded duration.
