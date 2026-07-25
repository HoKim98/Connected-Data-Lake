# Round 03 deployment opening gates

Status: Round 03 collected the Round 02 background state and rejected it. The
pod exceeded its deadline without starting the first init container because
cluster admission had rewritten the three image references to the local Harbor
prefix while only their upstream names existed in the node-local image store.
No data file, snapshot, warm-up, or performance observation was produced. The
exact Harbor-prefixed image names are now present on the registered nodes.
Round 03 uses a new namespace, Secret, and volume claim; the failed Round 02
claim is never reused. Runtime deployment, endpoint freezing, warm-up, and
performance measurement remain open.

## Frozen placement and isolation

- Namespace: `indis26-lakehouse-q6-20260724-r03`.
- Client: exact Control Plane node
  `00000000-0000-0000-0000-ac1f6bc7c432`.
- Storage application: exact A100 node
  `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`.
- The client has no PersistentVolumeClaim mount.
- Only the two exact-A100 phases mount the new
  `ceph-filesystem` ReadWriteMany 256-GiB claim, and they must never overlap.
  The one-shot materialization pod mounts it read-write; after that pod has
  completed, the runtime pod mounts it read-only.
- There is no Service. Both port 7070 and port 9000 use the same storage PodIP.
- No GPU resource is requested. No preferred scheduling rule or hostname
  fallback exists.

## OPEN-01: local artifacts and image identities

Builds are outside this static-authoring step. Before any apply:

1. Build the release client, server, materializer, and Wasm target with
   `nightly-2026-06-25` and `wasm32-unknown-unknown`.
2. Build the three local images named in the manifests.
3. Capture their immutable image identities.
4. Load the client image only on the exact Control Plane client and load the
   storage and generator images only on the exact A100 host.
5. Confirm that every local image resolves with `imagePullPolicy: Never`.

The client, server, materializer, and Wasm release artifacts are present. All
three container images were built. The storage and generator images were
loaded on the exact A100 host, and the client image was loaded on the exact
Control Plane host. Their remote entry points were inspected after loading.
The pinned Versity image was pulled on the exact A100 host.

## OPEN-02: runtime CLI capture

Before apply, capture rather than infer the following runtime help:

- `tpchgen-cli 3.0.0` subcommand help for `parquet`;
- the locally built materializer help;
- VersityGW 1.4.1 global and `posix` help;
- the locally built Result Return server help.

The generator flags in the manifest come from the packaged 3.0.0 source. The
Versity command is the already smoke-tested read-only form:
`--port :7070 --health /health --readonly posix --nometa /data`. The Result
Return arguments correspond to the local Clap definitions. Any disagreement
in the captured image help blocks deployment; flags must not be guessed.

## OPEN-03: Kubernetes preflight

Use only `/home/h/.kube/config` and explicitly pass `--context mobilex` on
every Kubernetes command. Perform a server-side schema dry run before creating
the namespace. Reconfirm both exact nodes are Ready and that every pod
contains the literal `nodeName` shown above. Any desktop hostname, alternate
context, alternate kubeconfig, or scheduler fallback rejects the round.

## OPEN-04: two-phase materialization

Do not create the runtime pod until `lakehouse-materialize-a100` has completed
successfully and its native Versity sidecar has terminated. The materializer
uses the writable S3 endpoint and an S3-backed MemoryCatalog, so the Iceberg
metadata graph and every registered data-file path use S3-family URIs without
Spark rename or path-rewrite behavior. The runtime phase then exposes the
frozen claim through read-only Versity and Wasm on one PodIP.

The checked-in 55-minute materialization deadline bounds the background data
preparation. Background progress is not charged as active work; its state and
outputs are read only after a later round opens.

The sequence must prove:

- exactly 50 generated LINEITEM Parquet files;
- Snappy and 128-MiB row-group settings from the generator invocation;
- one Iceberg v2 snapshot referencing the same 50 data objects;
- no data-file rewrite during registration;
- immutable raw and warehouse trees after registration.

The output JSON must report the final metadata URI, one snapshot identifier,
exactly 50 ordered file URIs, and the aggregate row count. An end-to-end
DataFusion static-table open, planned-file equality check, and one Result
Return scalar equality check remain mandatory. A failed materializer or a
non-S3 URI is a blocked gate, not an experiment result.

The materializer has passed a local VersityGW 1.4.1 end-to-end fixture:
Iceberg v2 creation, fast append, catalog reopen, nested relative-path
preservation, read-only StaticTable/DataFusion planning, planned-URI equality,
and the canonical fixture scalar all agreed. This validates the construction
and read path but does not satisfy the still-open container, Kubernetes, or
SF100 gates.

## OPEN-05: runtime credential

`01-s3-secret.example.yaml` contains placeholders and is excluded from
`kustomization.yaml`. Generate a new Round 03 access/secret pair only at the
opening gate, create the immutable namespaced Secret without printing either
value, and use that same Secret in the materialization and runtime phases.
No credential value may be stored in this source tree.

## OPEN-06: endpoint and measurement interface

After the storage PodIP exists, freeze that single PodIP for S3 and Result
Return. From the exact client pod, confirm the route remains on `eth0`, capture
its effective MTU and link evidence, and smoke one Range GET through port
7070. The client sampler must read only
`/sys/class/net/eth0/statistics/{rx_bytes,tx_bytes}`. A PodIP change or
interface change rejects all subsequent records.

The kustomization intentionally includes only the new Round 03 namespace and
PVC prerequisites. The Secret and all pod manifests remain excluded until
their separate server-side checks pass. The failed Round 02 resources remain
isolated as evidence and are not referenced by these manifests.
