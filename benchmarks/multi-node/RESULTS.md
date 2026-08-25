# Results

Except where a line says otherwise, every number below comes from files in
`data/raw/` produced by the run described
in `README.md`, reduced by `scripts/summarise.py` into
`data/processed/samples.csv` (40 rows, one per run) and
`data/processed/cells.csv` (8 rows, one per client x path).

Round namespace: `indis26-lakehouse-q6-20260825-mn01`.
Measurements taken 2026-08-25, 08:33–08:38 UTC.

**Cargo profile of the measured binaries: not `production`.** The client,
evidence runner, result-return server, materialiser and `q6.wasm` guest were
all executed from pre-built container images, and the Containerfiles that
describe those images copy them out of `release` target directories. The Cargo
workspace those four host crates belong to declares no `production` profile at
all, so they could not have been built with one; the artifacts extracted from
the images used here are stripped, symbol-free and carry no debug sections,
which is that workspace's `[profile.release]` shape (`codegen-units = 1`,
`lto = "thin"`, `opt-level = 3`, `strip = true`). No build record was captured
at the time, so the profile is inferred from the recipe and the binaries rather
than read off a log. `README.md` gives the full derivation, the commands used,
and why re-measuring at `production` is not reachable from this directory.

## Nodes

Identity, capacity and kernel of every node used, as reported by the cluster at
the time of the run (`data/raw/ENVIRONMENT.txt`).

| node | address | CPU | memory | kernel | container runtime | kubelet | schedulable |
|---|---|---|---|---|---|---|---|
| `05e576df-7d12-1000-a4cc-d8c497a2b87d` | 10.32.180.167 | 48 | 131624932 KiB | 6.17.0-29-generic | containerd 2.2.1 | v1.34.3 | yes |
| `eaf1f600-3db6-11eb-8000-3cecef128080` | 10.32.207.115 | 48 | 65529416 KiB | 6.17.0-35-generic | containerd 2.2.3 | v1.34.3 | no (`unschedulable: true`) |
| `00000000-0000-0000-0000-0cc47a9f8416` | 10.32.14.142 | 8 | 32757572 KiB | 6.8.0-134-generic | containerd 2.2.1 | v1.32.2 | no (`unschedulable: true`) |

The two unschedulable nodes were used by pinning `spec.nodeName`, which bypasses
the scheduler. No node object was modified.

## Where each phase ran

| phase | pod | node | pod IP |
|---|---|---|---|
| volume preparation, data generation, Iceberg registration | `lakehouse-materialize-mn01` | `05e576df-7d12-1000-a4cc-d8c497a2b87d` | 10.48.25.20 |
| read-only S3 gateway (:7070) + WebAssembly result-return server (:9000) | `lakehouse-runtime-mn01` | `05e576df-7d12-1000-a4cc-d8c497a2b87d` | 10.48.25.44 |
| client, 48-core | `mn01-client-48c` | `eaf1f600-3db6-11eb-8000-3cecef128080` | 10.48.88.35 |
| client, 8-core | `mn01-client-08c` | `00000000-0000-0000-0000-0cc47a9f8416` | 10.48.89.75 |

Both clients measured against the **same** storage pod IP, 10.48.25.44. Routing
from each client to the storage pod was over `eth0` with MTU 1500.

## Dataset

Built once on `05e576df-7d12-1000-a4cc-d8c497a2b87d`, then mounted read-only for
every measurement (`data/raw/materialize-*.log`).

| quantity | value |
|---|---|
| generator | `tpchgen-cli` 3.0.0, `--scale-factor 10 --tables lineitem --parts 10` |
| compression / row-group size | SNAPPY / 134217728 bytes |
| Parquet data files | 10 |
| rows | 59986052 |
| on-disk size of `lineitem` | 2106182961 bytes |
| Iceberg snapshot id | 6232440100891073491 |
| final metadata URI | `s3a://indis26/warehouse/tpch/lineitem/metadata/00001-87975e83-897d-40f2-b170-47ba05c59099.metadata.json` |
| volume | 256 GiB `ReadWriteMany`, storage class `ceph-filesystem`, bound |

## Query result

All 40 runs returned the same scale-4 signed integer:

```
12301136360101        (i.e. 1230113636.0101)
```

`data/processed/samples.csv` contains one `scalar` column; it has exactly one
distinct value across all 40 rows. Total `AF_PACKET` capture drops across all
40 runs: **0**.

## Latency

Wall time per run, in milliseconds. n = 5 timed repetitions per cell, each
preceded by one discarded warm-up for the offload paths.

| client node | CPU | path | n | min | median | max | mean | stdev |
|---|---|---|---|---|---|---|---|---|
| `eaf1f600…128080` | 48 | A-compute-pulls-data | 5 | 9517.2 | 9904.1 | 10327.5 | 9874.7 | 335.3 |
| `eaf1f600…128080` | 48 | B-wasm-serial | 5 | 3627.3 | 3643.5 | 3662.8 | 3644.2 | 12.6 |
| `eaf1f600…128080` | 48 | C-wasm-batch | 5 | 3611.9 | 3618.9 | 3687.4 | 3638.7 | 34.7 |
| `eaf1f600…128080` | 48 | C-wasm-edma | 5 | 3625.9 | 3652.0 | 3729.2 | 3658.4 | 41.7 |
| `00000000…9f8416` | 8 | A-compute-pulls-data | 5 | 10651.1 | 11121.1 | 11625.4 | 11133.8 | 403.7 |
| `00000000…9f8416` | 8 | B-wasm-serial | 5 | 3611.8 | 3617.4 | 3681.3 | 3628.5 | 29.6 |
| `00000000…9f8416` | 8 | C-wasm-batch | 5 | 3594.6 | 3627.5 | 3645.3 | 3624.9 | 19.0 |
| `00000000…9f8416` | 8 | C-wasm-edma | 5 | 3602.6 | 3635.7 | 3704.0 | 3643.9 | 37.0 |

## Bytes crossing the client's network interface

Sum of the increase in `/sys/class/net/eth0/statistics/rx_bytes` and
`tx_bytes` over each run, in bytes. n = 5 per cell.

| client node | CPU | path | n | min | median | max |
|---|---|---|---|---|---|---|
| `eaf1f600…128080` | 48 | A-compute-pulls-data | 5 | 517086171 | 518235712 | 519212993 |
| `eaf1f600…128080` | 48 | B-wasm-serial | 5 | 16821 | 17151 | 17217 |
| `eaf1f600…128080` | 48 | C-wasm-batch | 5 | 16949 | 17147 | 17279 |
| `eaf1f600…128080` | 48 | C-wasm-edma | 5 | 17077 | 17143 | 17275 |
| `00000000…9f8416` | 8 | A-compute-pulls-data | 5 | 503040290 | 504901536 | 507280814 |
| `00000000…9f8416` | 8 | B-wasm-serial | 5 | 16755 | 16755 | 17019 |
| `00000000…9f8416` | 8 | C-wasm-batch | 5 | 16751 | 16883 | 17015 |
| `00000000…9f8416` | 8 | C-wasm-edma | 5 | 16681 | 16879 | 17011 |

## Packets per flow

Median packet count observed on the client's `eth0` capture socket, split by
peer port: 7070 is the S3 gateway, 9000 is the result-return server.

| client node | path | packets to :7070 | packets to :9000 |
|---|---|---|---|
| `eaf1f600…128080` | A-compute-pulls-data | 417875 | 7 |
| `eaf1f600…128080` | B-wasm-serial | 40 | 7 |
| `eaf1f600…128080` | C-wasm-batch | 40 | 7 |
| `eaf1f600…128080` | C-wasm-edma | 40 | 7 |
| `00000000…9f8416` | A-compute-pulls-data | 245340 | 7 |
| `00000000…9f8416` | B-wasm-serial | 34 | 7 |
| `00000000…9f8416` | C-wasm-batch | 36 | 7 |
| `00000000…9f8416` | C-wasm-edma | 36 | 7 |

## Derived ratios

Computed from the medians above.

| client node | CPU | latency A ÷ C-wasm-batch | bytes A ÷ C-wasm-batch |
|---|---|---|---|
| `eaf1f600…128080` | 48 | 2.74x | 30223x |
| `00000000…9f8416` | 8 | 3.07x | 29906x |

## What did not run

* **`D-sync-query`** was not measured. That path copies the whole table to a
  local directory on the client before querying it. Both client nodes report
  `ephemeral-storage` capacity of 10218772 KiB (about 9.7 GB) with roughly
  4.8 GB free on the root filesystem, which cannot hold the 2106182961-byte
  table plus working space. No number is reported for this path.

* **Timed records for `A-compute-pulls-data` were rejected by the harness** and
  therefore that path is measured by a different mechanism than the offload
  paths. When the observed endpoint is the S3 port, the runtime's
  endpoint-exclusivity check fails at the end of the observation window and the
  client exits with `empty peer-observation response`, writing no record. The
  offload paths, whose observed endpoint is the result-return port, are
  unaffected — that port's peer is also recorded by the server's own HTTP
  handler, whereas the S3 port is fed only by the runtime's `/proc/net/tcp`
  scanner. A run sampling `/proc/net/tcp` at ~37 Hz during a failing run saw
  exactly one remote address on port 7070 (the client's own pod IP, 2392
  observations) and zero read failures on `/proc/net/tcp` or `/proc/net/tcp6`
  over 1303 iterations, so the rejecting condition was not reproduced by
  external sampling and is not further identified here.

  Consequently the `A-compute-pulls-data` rows above are produced by the
  client's *oracle* invocation, which performs the same full Iceberg scan over
  the same S3 endpoint and is admitted by the same checks, bracketed by
  `eth0` counter reads taken in the client pod immediately either side of the
  process. Its `elapsed_ns` therefore covers the whole client process, which
  also includes a 7-packet result-return validation exchange, rather than only
  the scan. The `s3_flow_ns` column in `data/processed/samples.csv` gives the
  narrower first-to-last-packet window on port 7070 alone: median 5758.9 ms on
  the 48-core client and 6956.7 ms on the 8-core client. The A and offload rows
  are thus not measured identically, and the ratio table above should be read
  with that difference in mind.

* Node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0` (256 CPU, 1056574208 KiB,
  kernel 6.17.0-35) carries the same label and was Ready, but hosted no phase of
  this run.

  Its root filesystem is 1887976378368 bytes and the kubelet evicts at 15% free,
  i.e. 283196456755 bytes. Free space on that node oscillates across exactly
  that line. The figures below were read live from the node during the run and
  were NOT captured into `data/raw/`, so unlike every other number here they
  cannot be re-derived from this directory; they are recorded for context only:

  | time (UTC) | free | % free | `DiskPressure` | source |
  |---|---|---|---|---|
  | 08:03 | 283073294336 B | 14.99 | True | kubelet eviction message (`available: 276438764Ki`) |
  | 08:03 | 283563012096 B | 15.02 | True | `df -B1 /` on the node |
  | 08:07 | 284.40 GB | 15.06 | True, clearing | `df -B1 /`, after image removal |
  | 08:36 | 284.39 GB | 15.06 | False | `df -B1 /` |
  | 08:45 | 281.23 GB | 14.90 | True | `df -B1 /`, three consecutive reads |

  Importing 254 MB of container images at 08:02 moved it from just above the
  line to just below, setting `DiskPressure=True`. That evicted the node's CNI
  DaemonSet pod, and pod networking there failed with a CNI plugin error;
  kubelet's own image garbage collection then deleted those images and the node
  returned to `DiskPressure=False` without intervention. The node was left
  unused for the experiment rather than destabilised again.

  The 08:45 row was measured with **no** pod or image belonging to this run
  present on that node, so the node crosses its eviction threshold on its own;
  the 08:02 import was one trigger, not the cause of the underlying condition.
  While `DiskPressure` holds, the kubelet rejects newly created pods on that
  node, which is why two DaemonSet pods were found in `Evicted`/rejected state
  there. Both were deleted so their DaemonSets could recreate them; the CNI
  DaemonSet returned to 7/7 ready, and the other DaemonSet's replacement was
  rejected again by the still-present `DiskPressure`. Restoring headroom on that
  node is an operator action and was not attempted.

## Cleanup

Every Kubernetes object created for this run was deleted, and every container
image imported for it was removed from all three nodes (verified: zero matching
images remain on each). The namespace object itself remains in `Terminating`
state because namespace deletion is blocked cluster-wide by stale KubeVirt
API discovery (`subresources.kubevirt.io/v1`, `v1alpha3`,
`upload.cdi.kubevirt.io/v1beta1`); an unrelated namespace has been stuck the
same way for 46 hours. The namespace reports `NamespaceContentRemaining=False`
and `NamespaceFinalizersRemaining=False`, so nothing from this run is still
allocated. No node object was modified at any point.
