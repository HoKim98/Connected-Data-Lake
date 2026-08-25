# Multi-node near-data query offload for an Iceberg lakehouse

This directory holds a measurement of **where analytical work should run** when
the data lives on one machine and the query engine lives on another.

The workload is TPC-H query 6 — a single-table scan with three range
predicates that returns exactly one number:

```sql
SELECT SUM(l_extendedprice * l_discount) AS revenue
FROM lineitem
WHERE l_shipdate  >= DATE '1994-01-01'
  AND l_shipdate  <  DATE '1995-01-01'
  AND l_discount BETWEEN 0.05 AND 0.07
  AND l_quantity  <  24;
```

The table is stored once, as an Apache Iceberg v2 table over Parquet, on a
shared POSIX volume attached to one node ("the storage node"). A client on a
*different* node answers the same query two ways:

* **`A-compute-pulls-data`** — the client opens the Iceberg table over an S3
  endpoint, reads every Parquet data file across the network, and evaluates the
  predicate and sum locally. The data moves to the compute.
* **`B-wasm-serial`, `C-wasm-batch`, `C-wasm-edma`** — the client sends the
  file list to a WebAssembly guest running *on the storage node*, which reads
  the Parquet locally and returns only the scalar. The compute moves to the
  data. The three variants differ in how many file requests are in flight
  (1, 8, 8) and whether the guest uses an `io_uring` DMA path.

Both routes must produce byte-identical results; the harness refuses to record
a measurement whose scalar disagrees with the independently computed one.

## What is measured

For every run the client records, from inside its own pod:

* `elapsed_ns` — wall time from planning start to result arrival.
* `rx_delta_bytes` / `tx_delta_bytes` — the pod's `eth0` byte counters read from
  `/sys/class/net/eth0/statistics/{rx,tx}_bytes` immediately before and after.
* per-flow packet counts, from an `AF_PACKET` capture socket bound to `eth0`,
  attributed to the S3 port (7070) and the offload port (9000) separately.
* the canonical scale-4 integer result, for the equality check.

## Topology

Three pods on three distinct physical nodes; the storage node is held fixed so
that the only thing varying between client rows is the client machine.

| role | pod | node | CPU | memory | kernel |
|---|---|---|---|---|---|
| storage + runtime | `lakehouse-runtime-mn01` | `05e576df-7d12-1000-a4cc-d8c497a2b87d` | 48 | 125 GiB | 6.17.0-29 |
| client (48-core) | `mn01-client-48c` | `eaf1f600-3db6-11eb-8000-3cecef128080` | 48 | 62 GiB | 6.17.0-35 |
| client (8-core) | `mn01-client-08c` | `00000000-0000-0000-0000-0cc47a9f8416` | 8 | 31 GiB | 6.8.0-134 |

The runtime pod runs two containers sharing one pod IP: a read-only S3 gateway
on port **7070** serving the volume, and the WebAssembly result-return server on
port **9000** with a peer-observation control socket on port **7071**.

## Reproducing

Everything below assumes a Kubernetes cluster with a `ReadWriteMany` storage
class and three schedulable nodes. Set these first:

```bash
export KUBECONFIG=/path/to/kubeconfig
export K8S_CONTEXT=mobilex        # kubectl context to use
export NS=indis26-lakehouse-q6-20260825-mn01
export STORAGE_NODE=05e576df-7d12-1000-a4cc-d8c497a2b87d
export CLIENT_NODE_A=eaf1f600-3db6-11eb-8000-3cecef128080
export CLIENT_NODE_B=00000000-0000-0000-0000-0cc47a9f8416
```

### 1. Images

Four images are needed. They are **not** pulled from a registry: every pod sets
`imagePullPolicy: Never`, so each image must already exist in the node's
containerd `k8s.io` namespace.

| image | contains | needed on |
|---|---|---|
| `harbor.mobilex.kr/docker.io/indis26/lakehouse-q6-storage:r06` | Iceberg materialiser, result-return server, `q6.wasm` guest | storage node |
| `localhost/indis26/tpchgen-cli:3.0.0-r02` | `tpchgen-cli` 3.0.0 data generator | storage node |
| `harbor.mobilex.kr/ghcr.io/versity/versitygw:v1.4.1` | S3-over-POSIX gateway | storage node |
| `harbor.mobilex.kr/docker.io/indis26/lakehouse-q6-client:r11e-net-e19b7fb3-97cad1c9` | DataFusion client and evidence runner | both client nodes |

#### Cargo profile of the binaries inside those images

**The binaries measured in this directory were not built with the `production`
Cargo profile, and this directory cannot prove from a captured build record
which profile they were built with.** What is established, and how:

* **The recipes name `release`.** The two images carrying code compiled from
  this tree are described by `contrib/indis26-lakehouse-q6/Containerfile.client`
  and `contrib/indis26-lakehouse-q6/Containerfile.storage`. Neither compiles
  anything; each copies an already-built artifact out of a `release` target
  directory: `target/release/indis26-lakehouse-q6-client`,
  `target/release/indis26-lakehouse-q6-evidence`,
  `contrib/indis26-lakehouse-q6/target/release/indis26-lakehouse-q6-server`,
  `contrib/indis26-lakehouse-q6/target/release/indis26-lakehouse-q6-materializer`,
  and `contrib/indis26-lakehouse-q6/target/wasm32-unknown-unknown/release/indis26_lakehouse_q6_guest.wasm`
  — the last of which becomes the `q6.wasm` the storage pod executes.
  `Containerfile.client` says as much in its own comment: the artifact is
  intentionally copied out of `target/`, and its release build is not performed
  by the container build.

* **A `production` build of those crates is not currently possible.** The
  `client`, `evidence`, `server` and `materializer` crates are members of the
  `contrib/indis26-lakehouse-q6` Cargo workspace, which declares exactly one
  optimized profile — `[profile.release]` with `codegen-units = 1`,
  `lto = "thin"`, `opt-level = 3`, `strip = true` — and no `production`
  profile at all. Run in that directory on 2026-08-25:

  ```text
  $ cargo build --profile production -p indis26-lakehouse-q6-client
  error: profile `production` is not defined
  ```

  Adding that profile is a change to the crate's manifest, not to this
  benchmark, and was not made.

* **The shipped binaries match that profile's shape.** The image IDs recorded
  in `data/raw/ENVIRONMENT.txt` (`02bcde8cb2f8` client, `ff21fca9a63c6`
  storage) were still present in the local image store, so the artifacts were
  extracted with `podman create` + `podman cp` and inspected on 2026-08-25:

  | artifact | `file` | `nm` | `.debug_*` sections |
  |---|---|---|---|
  | `/opt/indis26/datafusion-client` (90 332 928 B) | ELF 64-bit PIE, **stripped** | `no symbols` | 0 |
  | `/opt/indis26/result-return-server` (14 226 224 B) | ELF 64-bit PIE, **stripped** | `no symbols` | 0 |
  | `/opt/indis26/q6.wasm` (2 919 209 B) | WebAssembly MVP module | — | no `name` custom section |

  Stripped, symbol-free and debug-free is what `strip = true` produces and is
  inconsistent with an unstripped profile. It does not by itself distinguish
  `release` from any other stripped profile.

* **What is not established.** `data/raw/ENVIRONMENT.txt` records image IDs but
  no Cargo profile, no `rustc` version and no build command, and nothing in
  this directory ties image ID `02bcde8cb2f8` to a particular invocation of
  those Containerfiles. The identification above rests on the recipe held in
  the tree plus the shape of the binaries actually inside the image — not on a
  build log captured at the time.

* **Rebuilding at `production` and re-measuring is out of reach from here.**
  Beyond the missing profile, the campaign needs the three-node Kubernetes
  cluster described below with a `ReadWriteMany` storage class, all four images
  pre-loaded into each node's containerd `k8s.io` namespace, and the two
  unschedulable client nodes pinned by `spec.nodeName`. Every Kubernetes object
  created for the recorded round, and every image imported for it, was deleted
  when it finished.

Load a local image onto a node by streaming it into a privileged pod that has
the host's containerd socket bind-mounted, then importing it:

```bash
podman save --format docker-archive -o img.tar <image>
kubectl --context "$K8S_CONTEXT" -n "$NS" exec -i <privileged-pod> -- \
  /host/usr/local/bin/ctr -a /host/run/containerd/containerd.sock \
  -n k8s.io images import - < img.tar
```

Note that containerd may rewrite registry hosts. If a pod reports
`ErrImageNeverPull` for an image you just imported, check the exact reference
the kubelet asked for in `kubectl describe pod` and add that tag:

```bash
ctr -n k8s.io images tag ghcr.io/versity/versitygw:v1.4.1 \
                        harbor.mobilex.kr/ghcr.io/versity/versitygw:v1.4.1
```

### 2. Namespace, volume and credential

```bash
kubectl --context "$K8S_CONTEXT" apply -f manifests/00-namespace.yaml
kubectl --context "$K8S_CONTEXT" apply -f manifests/02-pvc.yaml   # 256Gi RWX

# Fresh S3 credentials. These are never written to this tree.
kubectl --context "$K8S_CONTEXT" -n "$NS" create secret generic lakehouse-s3-credentials \
  --from-literal=access-key-id="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
  --from-literal=secret-access-key="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
```

### 3. Build the table

`manifests/03-materialize-pod.yaml` runs, on the storage node, in order:
create the directory layout, start a writable S3 gateway, generate the
`lineitem` table with `tpchgen-cli`, then register those files as an Iceberg v2
snapshot without rewriting any data file.

```bash
kubectl --context "$K8S_CONTEXT" apply -f manifests/03-materialize-pod.yaml
kubectl --context "$K8S_CONTEXT" -n "$NS" wait --for=condition=Ready=false \
  pod/lakehouse-materialize-mn01 --timeout=60m
kubectl --context "$K8S_CONTEXT" -n "$NS" logs lakehouse-materialize-mn01 -c materializer
```

The scale factor and part count are set inline in that manifest
(`--scale-factor 10 --parts 10`). The materialiser prints the metadata URI,
snapshot id, file count and row count; keep the metadata URI:

```bash
export META=s3a://indis26/warehouse/tpch/lineitem/metadata/00001-…​.metadata.json
```

### 4. Runtime and clients

```bash
kubectl --context "$K8S_CONTEXT" apply -f manifests/04-runtime-pod.yaml
kubectl --context "$K8S_CONTEXT" apply -f manifests/05-client-pods.yaml
```

Both client nodes here are marked `SchedulingDisabled`. The manifests therefore
pin `spec.nodeName` directly, which bypasses the scheduler; no node object is
modified.

> The S3 gateway's readiness probe must be an `exec` probe, not `httpGet`. An
> `httpGet` probe makes the kubelet open a TCP connection to port 7070 every few
> seconds, and the runtime's endpoint-exclusivity check then rejects the
> measurement because a peer other than the client touched the observed port.

### 5. Measure

```bash
export RAW=$PWD/data/raw
export REPS=5
bash scripts/run-campaign.sh
python3 scripts/summarise.py          # writes data/processed/*.csv
```

`run-campaign.sh` performs, per client: five `A-compute-pulls-data` runs, then
for each offload path one warm-up followed by `REPS` timed runs. Each client
must first produce an *oracle* record — a pre-measurement run that computes the
expected plan and scalar — because every timed run is checked against it.

Two environment variables are read by the client binary itself:

* `INDIS26_PHASE` — must be `warmup` or `timed`; the runtime keys its
  observation window on it, and the two are recorded separately.
* `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` — injected from the secret.

The client refuses to overwrite an existing output file, so each run needs a
unique `--record-id` and a fresh `--output` path.

## Files

* `RESULTS.md` — the measurements, with units and sample counts.
* `ANALYSIS.md` — what they mean.
* `manifests/` — every Kubernetes object created for this round.
* `scripts/run-campaign.sh` — the driver used to produce `data/raw/`.
* `scripts/summarise.py` — reduces `data/raw/` to `data/processed/`.
* `data/raw/` — one JSON file per run, plus `ENVIRONMENT.txt`.
* `data/processed/` — per-sample and per-cell CSVs.
