# polylogy

The polylogy works and gateway routes: one wasm-direct guest module that
composes polylogy-graph, polylogy-probe, polylogy-control and polylogy-kube.
It builds for `polyasm32-unknown-unknown` into `polylogy.poly` and for the
host from the same source (`--features std`).

## Usage

`polylogy::Namespace` is one global topology namespace. It joins this
machine's walk, the graph of every peer gateway, every Kubernetes context of
the configuration (nodes as machines, read through `kubectl` get and list
calls), the network paths to them and the fragment files
`namespace.fragments` names. A caller asks the namespace for devices by
condition and owns the answer as a `Claim`; dropping the `Claim` returns the
devices, as a Rust value returns its resources.

### Plan and deployment

`Namespace::plan(&PlanDemand, &dyn Costs)` places the tasks of one work over
every class that names a runtime `target` (polylogy-graph `plan`): the host
lane runs on this machine and the physical form on every machine with a
gateway, and the demand's own `host` and `gateways` take precedence. `Namespace::deploy(&plan, holder, pid)`
holds each group from the owner of its machine in its form and ring order
and answers a `Deployment` of `Held { group, claim, endpoint }`: `InProcess`
for a physical group on this machine, `Executor { machine, gateway, lease }`
elsewhere. Dropping a held group returns its devices.
`Namespace::with_classes` opens the configured namespace with a runtime's
own classes.

### Claim, path and drawing

```rust
use polylogy::{Claim, Demand, Format, Line, Namespace};

async fn usage() -> polylogy::Result<()> {
    // this machine + peer gateways + Kubernetes contexts of /etc/polylogy/config.json
    let ns = Namespace::open().await?;

    let claim: Claim = ns
        .claim(
            Demand::class("furiosa.ai/rngd")
                .count(3..=4)            // 3, 3..=4, 3.., ..=4
                .numa_local()            // every card on one NUMA node
                .peer_direct()           // every ring step through one PCIe switch
                .on("machine selector")  // below a machine, node, cluster or switch
                .label("key", "value"),  // device attribute, node label or cluster label
        )
        .await?;
    for device in claim.devices() {
        // ring order: device.id, device.machine, device.bdf or
        // device.cluster + device.node + device.unit, device.ordinal, device.numa_node
    }
    claim.release().await?; // returns the devices with the report of every change
    // drop(claim) returns them as well

    let path = ns.path("vertex a", "vertex b")?;
    for hop in &path.hops {
        let confirmed = hop.line == Line::Solid; // Line::Dotted: an inferred link
        let _ = (confirmed, &hop.from, &hop.to, hop.kind, hop.realm, hop.rtt_us);
    }
    let _summary = (path.solid(), path.dotted(), path.text());

    let dot: String = ns.render(Format::Dot); // Format::Json, Format::Text
    let _ = dot;
    Ok(())
}
```

A selector names a vertex by id, alias, machine id, hostname, Kubernetes
node name, node address, cluster name, switch name, BDF or device name.
`Namespace::open_from(file)` reads another configuration,
`Namespace::over(node)` takes a loaded `Node`, and `Namespace::local(&[class])`
keeps this machine alone with added classes. `ns.place(&demand)` answers the
placement alone, `ns.select(selector)` the vertices, `ns.class(name)` the
class, `ns.claim_for(demand, holder, pid)` claims for another holder process,
and `claim.renew(ttl_ms)`, `claim.lease()`, `claim.outcomes()` and
`claim.into_lease()` reach the lease behind a claim.

```toml
[dependencies]
# a library user: the works and the route stay out (the workspace entry sets
# default-features = false); a runtime binary adds features = ["runtime"] and
# releases inside drop
polylogy = { workspace = true }
```

### Who grants and who returns

| Placed device                                                                                                    | Grant                                                                                                                                     | Return on drop or `release`                                     |
| ---------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| this machine                                                                                                     | its lease ledger (`Ledger::acquire`, holder pid recorded)                                                                                 | the ledger releases                                             |
| a machine a peer gateway serves                                                                                  | `POST /polylogy/v1/leases` on that peer, held for its TTL between `renew` calls; a class the peer keeps on file travels as the peer's own | `POST /polylogy/v1/leases/<id>/release`                         |
| a device of a read-only cluster (every context this machine's `kubernetes.contexts` leaves at `writable: false`) | a recorded lease in this machine's ledger (`Ledger::hold`): zero hardware changes, zero cluster writes                                    | the ledger removes the record                                   |
| a device of a context this machine's `kubernetes.contexts` marks `writable: true`                                | a holder Pod bound to the node and requesting the units (`kubectl --context <ctx> create`), plus the recorded lease                       | the holder Pod leaves (`kubectl delete pod`), the record leaves |

| Build                                                              | Drop                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| host binary with feature `runtime` (NPU runtime, `polylogy-claim`) | releases before `drop` returns, on a thread of its own over a runtime with the default eDMA (io-uring)                                                                                                                                                                                                                                                                                                                                                                                              |
| module the runtime loads (polyasm32 guest, `std` host cdylib)      | releases before `drop` returns: runs `polylogy-claim --return '<Return>'` (resolved over `toolDirs` when the claim is granted), checks its `process::status` for the first 10 ms, the span a local release takes, and then waits for its exit in the host's `process::wait` for the rest of the tool deadline, so a local release returns as the tool exits and a long release (VFIO mode) costs the waiting thread close to zero CPU; process spawn, status and wait complete inline on every eDMA |
| holder process ends first                                          | the ledger reclaims the lease once the pid is gone and the TTL passes                                                                                                                                                                                                                                                                                                                                                                                                                               |

`<Return>` is the JSON `polylogy::namespace::Return` of the claim: the lease
and its owner (`{"ledger": <control config>}`, `{"peer": "address:port"}` or
`{"holder": {"config", "pod"}}`) and the log file
`<state>/proc/release-<lease>.err`. The tool releases through that owner,
removes the log file once the release succeeds and keeps the failure there
otherwise. A deployment of the module places `polylogy-claim` in one of the
`toolDirs`; where they lack it, the claim prints so when it is granted,
`Claim::release` returns the devices, and a dropped claim stays with the
ledger's reclaim.

### Dynamic resource allocation mapping

| Kubernetes DRA        | polylogy                                                                                                                                                                         |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DeviceClass           | `AcceleratorClass`: a file under `<state>/classes`, a class added by the caller, a class a peer gateway keeps, or a Kubernetes extended resource, DRA driver or DeviceClass name |
| ResourceSlice         | the device vertices of the graph (`PciFunction`, `KubeDevice`) with their availability                                                                                           |
| ResourceClaim         | `Demand`                                                                                                                                                                         |
| AllocationResult      | `Lease` (and `Placement`, the ring-ordered devices)                                                                                                                              |
| claim deletion        | `Claim` drop, or `Claim::release`                                                                                                                                                |
| the claim's owner Pod | the `Claim` holder: holder name and pid                                                                                                                                          |

### Lines and realms

Every edge carries a `Line` and every vertex a `Realm`.

| Value            | Meaning                                                                                                                                                                                                                                                    | Graphviz                                          | `Path::text`    |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- | --------------- |
| `Line::Solid`    | a link this machine observes: PCIe, an LLDP cable, a switch forwarding entry on an edge port holding that single station, containment, VFIO passthrough, a router's MAC from the neighbour table; a route whose both ends join through solid traffic edges | solid edge                                        | `a -[kind]-> b` |
| `Line::Dotted`   | a link the walk infers: cluster membership, a traced route, an API endpoint, a Kubernetes device inside its node, a node's MAC (its address comes from the cluster API), a forwarding entry on an uplink or a shared port                                  | `style=dotted`                                    | `a .[kind].> b` |
| `Realm::Owned`   | a vertex polylogy walks and controls                                                                                                                                                                                                                       | solid outline                                     | `b`             |
| `Realm::Foreign` | a cluster, router, internet region, Kubernetes device, or a machine known only through a cluster API                                                                                                                                                       | dotted outline; a foreign machine's box is dotted | `b (foreign)`   |

Two observations of one vertex merge with `Owned` over `Foreign` and `Solid`
over `Dotted`. A path takes the fewest dotted hops, then the fewest hops,
over edges that carry traffic. An internet region (`internet:<prev>~<next>`)
stands for every public or silent hop of a traced route.

### Kubernetes clusters as machines

Each context of `kubernetes.contexts` becomes `cluster:<ctx>` (foreign, its
API URL and addresses as aliases, `writable` from the context entry). Each
node becomes a machine of origin `kubernetes`: `machine:<machineID>` (the same
vertex the probe of that host writes) or `node:<ctx>/<node>`, with the alias
`node:<ctx>/<node>`, its labels, addresses, capacity, allocatable resources
and readiness, joined to the cluster by a dotted `member` edge. Each unit of
an extended resource becomes `kdev:<ctx>/<node>/<resource>/<i>` (one pooled
vertex with `capacity.units` past `unitLimit`), and each ResourceSlice device
`kdev:<ctx>/<node|*>/<driver>/<pool>/<device>`. A unit a pending or running
pod requests is `Held` by that pod, a device an allocated ResourceClaim names
is `Held` by that claim, every other device is `Free`. The `paths` section
traces every API and node address: the path runs from the switch port across
the cable of the egress interface, through `router:<address>` and internet
regions, to the node. Once the peer graphs merge, a `router:<address>` whose
address a peer machine's interface carries joins that machine
(`Graph::resolve_routers`), so a path to a peer ends at its machine vertex.

```json
{
  "toolDirs": ["/home/user/.local/bin", "/usr/sbin", "/usr/bin"],
  "peers": ["10.38.36.5:9180"],
  "namespace": { "openProbe": false },
  "kubernetes": {
    "kubeconfig": "/home/user/.kube/config",
    "contexts": ["mobilex", { "name": "polylogy-shim", "writable": true, "labels": {} }],
    "kubectl": "kubectl",
    "unitLimit": 64,
    "secs": 60
  },
  "paths": { "maxHops": 16, "onLinkHops": 2, "concurrency": 32, "secs": 40, "nodes": true, "targets": [] }
}
```

A context reads with `config view --minify`, `get --raw /version`,
`get nodes`, `get pods --all-namespaces` (a jsonpath of node, phase and
requests), `get resourceslices` and `get resourceclaims`: get and list calls
alone. `writable: true` on a context entry of this machine's configuration
marks a cluster where a claim creates its holder Pod (the polylogy-kube API of
this crate), through that section's `kubeconfig` and `kubectl`; that entry
alone grants the write right, and every other cluster, a cluster vertex from a
fragment or a peer included, takes claims as recorded leases.
`namespace.kubeNamespace` names the Kubernetes namespace of those Pods and
`namespace.holderImage` their container image (`polylogy-holder` by default).

### Works, routes and the command line

```sh
echo '{"config":"/etc/polylogy/config.json","demand":{"class":"furiosa.ai/rngd","request":1},"drop":true}' |
  wasm-direct run --namespace polylogy --name claim polylogy.poly
echo '{"from":"machine:<id>","to":"cluster:mobilex"}' | wasm-direct run --namespace polylogy --name path polylogy.poly
echo '{"format":"dot","raw":true}' | wasm-direct run --namespace polylogy --name render polylogy.poly | dot -Tsvg -o ns.svg
curl 'http://<gateway>/polylogy/v1/namespace?format=dot'
curl 'http://<gateway>/polylogy/v1/path?from=<selector>&to=<selector>'
curl -X POST http://<gateway>/polylogy/v1/claims -d '{"demand":{"class":"furiosa.ai/rngd","request":1},"holder":"me"}'
polylogy-claim --config FILE --class NAME --count 2..=4 --numa-local [--peer-direct] [--on SEL] \
    [--label K=V] [--vfio] [--class-file FILE] [--hold-ms N] [--release]
polylogy-claim --return '<Return>'
```

`POST /polylogy/v1/claims` answers `{devices, lease}` and hands the lease
over (`Claim::into_lease`); the gateway's ledger keeps it for its TTL, and
`/polylogy/v1/leases/<id>/renew` and `/release` act on it. `polylogy-claim`
builds with `cargo build --release -p polylogy --no-default-features
--features runtime --bin polylogy-claim` and prints what every peer gateway
serves, the devices, the lease state and the open, claim and return
milliseconds; with `--return` it performs the one release a dropped claim
hands over and prints its report.

## Build

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p polylogy \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
cargo check -p polylogy --features std     # or --features unwind (no_std host build)
```

The `works` feature (default) carries the works and the route; a library user
takes `default-features = false`, plus `runtime` inside a runtime binary.

## Works

`wasm-direct run --namespace polylogy --name <work> polylogy.poly` reads one
JSON request from standard input and prints `{"ok": …}` or
`{"error": {"kind", "message"}}`. Standard input and output are pipes
(`echo '{…}' | wasm-direct run … | cat`). Every request takes `config` (the
configuration file, `/etc/polylogy/config.json` by default) and `classes`
(accelerator classes besides `<state>/classes/*.json`).

| Work                         | Request                                                | Answer                                                                         |
| ---------------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------------ |
| `discover`                   |                                                        | the topology fragment of this machine and its summary                          |
| `status`                     | `openProbe`                                            | availability per function, counts per class                                    |
| `network`                    |                                                        | the SNMP crawl (config `snmp`) and its fragment                                |
| `graph`                      | `scope` (`local`, `cluster`), `network`, `openProbe`   | the graph merged with every peer's, the peer serving each machine              |
| `place`                      | `demand`, `scope`, `calibration`, `openProbe`, `graph` | the k range, free and held cards, the ring-ordered placement                   |
| `lease`                      | control `Request` fields, `scope`                      | a lease on the placed cards, on the machine the placement names                |
| `leases`, `renew`, `release` | `lease`, `ttlMs`                                       | the ledger                                                                     |
| `act`                        | `actions`                                              | the control actions in order with their readings                               |
| `vm`                         | `lease`, `spec`, `stop`                                | the VM of a VFIO lease                                                         |
| `calibrate`                  | `samples`, `edges`, `measure`, global terms            | `<state>/calibration.json`                                                     |
| `launch`, `works`, `stop`    | `Launch` fields, `machine`; `name`                     | launches in cgroups, here or on the peer serving `machine`                     |
| `agent`                      | agent settings                                         | the node agent, one JSON line per heartbeat                                    |
| `control-plane`              | `passes`                                               | polylogy-kube reconcile passes                                                 |
| `claim`                      | `demand`, `holdMs`, `drop`                             | the namespace claim, held, then returned by `release` or by drop, with timings |
| `path`                       | `from`, `to`                                           | the namespace path hop by hop with its line                                    |
| `render`                     | `format` (`dot`, `json`, `text`), `raw`                | the namespace drawing; `raw` prints it alone                                   |

## Routes

One `#[offload]` route serves both APIs in `wasm-direct gateway`:

- `/polylogy/v1`: identity, `graph`, `cluster`, `devices`, `place`,
  `leases[/<id>[/renew|/release|/vm]]`, `actions`, `works[/<name>]`,
  `calibration`, `classes`, `agent/view`, `agent/sync`, `namespace?format=`,
  `path?from=&to=`, `claims` (a lease held for its TTL);
- `/api`, `/apis`, `/version`, `/healthz`, `/livez`, `/readyz`, `/openapi`:
  the Kubernetes API of polylogy-kube over `<state>/kube`.

## Configuration

`/etc/polylogy/config.json` holds every crate's fields: `state` and the
control fields, `snmp`, `kube`, and these:

```json
{
  "peers": ["10.38.36.5:9180"],
  "namespace": {
    "scope": "cluster",
    "network": false,
    "openProbe": true,
    "fragments": [],
    "kubeNamespace": "default",
    "holderImage": "polylogy-holder",
    "ttlMs": null,
    "holder": null
  },
  "agent": {
    "nodeName": null,
    "api": "10.38.36.88:9180",
    "heartbeatSecs": 10,
    "rescanEvery": 6,
    "pollMs": 1000,
    "modulesDir": null,
    "beats": 0,
    "openProbe": true
  }
}
```

A peer graph joins the cluster graph by vertex id; the machine vertices of
each peer's graph name the gateway that leases, acts and launches there.

## Node agent

The agent registers the Node (capacity and allocatable per accelerator class,
allocatable equal to the free cards), its `kube-node-lease` Lease, its
Topology (the status graph and the calibration the scheduler places by) and
the classes on file. For every pod bound to the node it prepares volumes,
takes one polylogy lease per DeviceLease with the granted cards first in ring
order, runs init containers in order and containers in cgroups
(`polylogy-work` through `wasm-direct run`, OCI through `podman run`,
`polylogy-vfio` as the VM of the VFIO lease), follows the restart policy and
the probes, and on deletion stops the containers, releases the cards and
confirms the delete. With `agent.api` set, it reads and writes the store of
that control-plane gateway through `/polylogy/v1/agent/view` and
`/polylogy/v1/agent/sync`; otherwise it works on `<state>/kube` directly.
Container output lands in `<state>/proc/<id>.{out,err}`, which `pods/log`
reads for the container id `polylogy://<id>`.

A `polylogy-work` container names its module as `image` (a path, or a file
under `agent.modulesDir`) and its work as `command[0]` (`namespace/name`); the
rest of `command` and `args` go to `wasm-direct run`. Its `workingDir` maps
through the container's `volumeMounts` (longest `mountPath`, then `subPath`)
to the host directory the work runs in, so a work reads and writes its volumes
by relative paths. The pod `env` is the whole process environment, which also
carries the runtime's own settings such as `WASM_DIRECT_EDMA_KIND`.
