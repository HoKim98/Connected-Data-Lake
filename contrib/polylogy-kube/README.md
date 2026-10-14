# polylogy-kube

The Kubernetes API of polylogy: a wasm-direct guest library (`no_std` + `alloc`) that serves the Kubernetes REST surface from a file-backed store and runs the control plane over it.
It reaches the system through the wasm-direct-core `fs`, `clock` and `time` operations and wasm-direct-http, and it touches zero hardware: the polylogy node agent acts on what the store says through polylogy-control.
The same source builds for `polyasm32-unknown-unknown` and for the host (`std`).

## Store

`<state>/kube`, with `state` from `/etc/polylogy/config.json` (`/run/polylogy` by default):

| File            | Content                                                                |
| --------------- | ---------------------------------------------------------------------- |
| `lock`          | `flock` exclusive for writes, `LOCK_SH` for reads                      |
| `snapshot.json` | `{"seq": S, "objects": {"<plural.group>/<namespace>/<name>": object}}` |
| `journal.jsonl` | `{"base": S}`, then one `{"seq", "type", "key", "object"}` per change  |

The journal sequence is every object's `resourceVersion` and every list's version.
A journal past `kube.compactRecords` records or `kube.compactBytes` bytes folds into the snapshot and keeps its last `kube.keepRecords` records for watchers.

## API

- Discovery: `/api`, `/apis`, `/apis/<group>`, the resource list of each group version, and the aggregated `apidiscovery.k8s.io/v2` form.
- OpenAPI: `/openapi/v3` with one document per group version (every `patch` operation lists the field strictness parameter kubectl looks for), `/openapi/v2` as JSON and as the gnostic protobuf header.
- Verbs: get, list (label and field selectors, `limit` and `continue`), watch (journal frames, `sendInitialEvents` with the `k8s.io/initial-events-end` bookmark, keep-alive frames, 410 past the journal), create (`generateName`), update with optimistic concurrency, patch, delete and deletecollection.
- Patch types: JSON merge, JSON patch (`add`, `remove`, `replace`, `move`, `copy`), strategic merge with the registry's list keys and directives, and server-side apply in its JSON form.
- Deletion: finalizers hold an object with `deletionTimestamp`; `Foreground` and `Orphan` propagation through the `foregroundDeletion` and `orphan` finalizers; a pod on a Ready node waits for its node agent through its grace period.
- Subresources: `status`, `scale`, `binding`, `eviction`, `finalize`, `log`.
- Representations: objects, `meta.k8s.io/v1` Table (the columns kubectl prints, CRD printer columns), PartialObjectMetadata.
- Request bodies: JSON, and the Kubernetes protobuf envelope of the kinds kubectl's typed clients write (`proto.rs`).
- Failures: `metav1.Status`.

## Registry

core/v1, apps/v1, batch/v1, storage.k8s.io/v1, coordination.k8s.io/v1, discovery.k8s.io/v1, node.k8s.io/v1, scheduling.k8s.io/v1, apiextensions.k8s.io/v1, and polylogy.io/v1:

| Kind               | Scope                         | Content                                                                                                                                                   |
| ------------------ | ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Topology`         | cluster, named after the node | `status.graph`: the node's `polylogy_graph::Graph` with availability; `status.calibration`; `status.accelerators`: free and total per class               |
| `AcceleratorClass` | cluster                       | `spec`: one `polylogy_graph::AcceleratorClass`; `spec.name` is the resource name nodes advertise                                                          |
| `DeviceLease`      | namespaced, owned by its pod  | `spec`: `nodeName`, `pod`, `class`, `resource`, `request`, `limit`, `count`, `mode`, `devices` in ring order, `score`; `status.phase` from the node agent |
| `NetworkScope`     | cluster                       | the SNMP seeds, communities and scopes of the probe                                                                                                       |

A CustomResourceDefinition registers its served versions at once, with its short names, categories, status and scale subresources and printer columns.
A fresh store holds the namespaces `default`, `kube-system`, `kube-public` and `kube-node-lease`, the RuntimeClasses `polylogy-work`, `polylogy-oci` and `polylogy-vfio`, and the default StorageClass `polylogy-local` of the local provisioner.

## Control plane

Every write runs the controllers under the store lock before its commit; the `control-plane` work runs them every `kube.reconcileMs` for what time drives.

- Namespaces: a deleting namespace deletes its content, then leaves.
- Garbage collection: owner references, orphaning and foreground deletion; the DeviceLeases of ended pods.
- Node lifecycle: a node whose `kube-node-lease` Lease and Ready heartbeat age past `kube.nodeGraceSecs` turns `Unknown` with the `unreachable` taints; its pods leave after `kube.evictionSecs` or their toleration.
- Workloads: Deployment, ReplicaSet, ReplicationController, StatefulSet with its claims, DaemonSet, Job, CronJob.
- Volumes: claims bind to the smallest fitting volume; a claim of a class whose provisioner is `kube.localProvisioner` gets a `local` volume under `kube.localRoot` on the node of its first consumer (`volume.kubernetes.io/selected-node`), or a `hostPath` volume for an `Immediate` class.
- Services: cluster IPs from `kube.serviceCidr`, node ports from `kube.nodePorts`, and one Endpoints object and one EndpointSlice per selector.
- Scheduler: Ready nodes with a live heartbeat, `unschedulable`, taints and tolerations, `nodeSelector`, required node affinity, claims and the node affinity of their volumes, and requests within allocatable.
- Admission: a pod created with `spec.nodeName` that asks for an accelerator class takes its grant on that node, or ends in phase `Failed` with reason `OutOf<resource>`.

### Accelerator grants

An extended resource an AcceleratorClass names is an elastic grant: the pod's request is the fewest cards, its limit the most.
On a node with a Topology the scheduler calls `polylogy_graph::place` with the free cards minus the cards every DeviceLease of the node holds, and grants `k = min(limit, free)` when `k ≥ request`, with the ring-ordered card set the model ranks fastest.
A node outside the Topology registry grants by `status.allocatable[resource]` minus its DeviceLease counts.
Among nodes the larger grant wins, then the faster modelled step, then the node with the most room; among pods of equal priority and creation second the smaller minimum goes first.

The binding writes `spec.nodeName`, one DeviceLease per class and the pod annotation `polylogy.io/grants` (`{resource: {lease, count, devices}}`).
Pod annotations set the demand:

| Annotation                    | Field of `polylogy_graph::Demand` |
| ----------------------------- | --------------------------------- |
| `polylogy.io/footprint-bytes` | `footprint_bytes`                 |
| `polylogy.io/counts`          | `counts` (`3,4`)                  |
| `polylogy.io/workload`        | `workload` (JSON)                 |
| `polylogy.io/translated`      | `translated`                      |

`runtimeClassName: polylogy-vfio` leases in `vfio` mode, every other pod in `host` mode.

## Node agent

The node agent registers its Node and Topology, renews `kube-node-lease/<node>` and the Ready condition, watches the pods and DeviceLeases of its node, acquires and releases the hardware leases through polylogy-control, reports pod status, confirms a deletion with `DELETE …?gracePeriodSeconds=0`, and writes container output to `<state>/proc/<id>.{out,err}` with `containerID: polylogy://<id>` in the container status, which `pods/log` reads.

## Settings

`/etc/polylogy/config.json`, object `kube`: `nodeGraceSecs`, `evictionSecs`, `compactRecords`, `compactBytes`, `keepRecords`, `watchPollMs`, `watchSecs`, `heartbeatSecs`, `reconcileMs`, `version`, `localProvisioner`, `localRoot`, `serviceCidr`, `nodePorts`.

## Builds and works

```sh
# host check
cargo check -p polylogy-kube
# guest: polyasm32 cdylib with the route and the works
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=cranelift' \
  cargo +polyasm-stage1-current rustc --release --lib -p polylogy-kube --features works \
  --crate-type cdylib --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
# host cdylib of the same source
cargo rustc --release --lib -p polylogy-kube --features works,std --crate-type cdylib
# the API: a gateway over a directory holding polylogy_kube.poly or libpolylogy_kube.so
wasm-direct gateway --addr 127.0.0.1:8443 --watcher-dir <dir>
# the works
wasm-direct run --namespace polylogy-kube --name reconcile polylogy_kube.poly
wasm-direct run --namespace polylogy-kube --name control-plane polylogy_kube.poly
wasm-direct run --namespace polylogy-kube --name summary polylogy_kube.poly
# reconcile and summary over another configuration file
echo '{"config":"/etc/polylogy/config.json"}' |
  wasm-direct run --namespace polylogy-kube --name summary polylogy_kube.poly
```

A kubeconfig names the gateway as `server: http://<addr>`.
The polylogy crate serves the same API from its own route through `polylogy_kube::owns` and `polylogy_kube::serve`.
