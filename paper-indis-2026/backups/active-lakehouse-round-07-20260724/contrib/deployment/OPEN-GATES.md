# Round 06 deployment opening gates

Status: the r05 materialization completed on the exact A100, and Round 06
admitted its 50-file Iceberg snapshot on the new r05 claim. The final r06
runtime and client are Ready on their exact A100 and Control Plane nodes with
zero restarts. The client has no volume; only the runtime mounts the active
claim, read-only. Direct PodIP endpoints, `eth0` ifindex, the host 100-Gbit/s
route, the pre-freeze plan/scalar oracle, and the immutable frozen config are
resolved. No warm-up or timed query has started.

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

Do not create the runtime pod until `lakehouse-materialize-a100-r05` has completed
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

The materializer and Round 06 runtime gates admitted the SF100 table: one
Iceberg v2 snapshot references exactly 50 ordered Parquet objects and
600037902 rows, the data and warehouse trees are non-writable through the
runtime mount, and the pre-freeze DataFusion and Result Return scalars agree.

## OPEN-05: runtime credential

`01-s3-secret.example.yaml` contains placeholders and is excluded from
`kustomization.yaml`. The campaign created its immutable namespaced Secret
without printing either value and references that same Secret from the S3
runtime and exact client.
No credential value may be stored in this source tree.

## OPEN-06: endpoint and measurement interface

After the storage PodIP exists, freeze that single PodIP for S3 and Result
Return. From the exact client pod, confirm the route remains on `eth0`, capture
its effective MTU and link evidence, and smoke one Range GET through port
7070. The client sampler must read only
`/sys/class/net/eth0/statistics/{rx_bytes,tx_bytes}`. A PodIP change or
interface change rejects all subsequent records. The frozen values are client
PodIP `10.48.27.223`, storage PodIP `10.48.87.115`, client `eth0` ifindex 292,
S3 `http://10.48.87.115:7070`, and Result Return
`http://10.48.87.115:9000`; the client S3 health and oracle data scan passed.

The kustomization includes only the isolated namespace and active r05 PVC
prerequisites. The Secret and pod manifests remain separately controlled. All
rejected prior resources remain isolated as evidence and are not referenced.
