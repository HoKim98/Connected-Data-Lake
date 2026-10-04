# polylogy

The polylogy works and gateway routes: one wasm-direct guest module that
composes polylogy-graph, polylogy-probe, polylogy-control and polylogy-kube.
It builds for `polyasm32-unknown-unknown` into `polylogy.poly` and for the
host from the same source (`--features std`).

## Build

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p polylogy \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
cargo check -p polylogy --features std     # or --features unwind (no_std host build)
```

## Works

`wasm-direct run --namespace polylogy --name <work> polylogy.poly` reads one
JSON request from standard input and prints `{"ok": …}` or
`{"error": {"kind", "message"}}`. Standard input and output are pipes
(`echo '{…}' | wasm-direct run … | cat`). Every request takes `config` (the
configuration file, `/etc/polylogy/config.json` by default) and `classes`
(accelerator classes besides `<state>/classes/*.json`).

| Work | Request | Answer |
|---|---|---|
| `discover` | | the topology fragment of this machine and its summary |
| `status` | `openProbe` | availability per function, counts per class |
| `network` | | the SNMP crawl (config `snmp`) and its fragment |
| `graph` | `scope` (`local`, `cluster`), `network`, `openProbe` | the graph merged with every peer's, the peer serving each machine |
| `place` | `demand`, `scope`, `calibration`, `openProbe`, `graph` | the k range, free and held cards, the ring-ordered placement |
| `lease` | control `Request` fields, `scope` | a lease on the placed cards, on the machine the placement names |
| `leases`, `renew`, `release` | `lease`, `ttlMs` | the ledger |
| `act` | `actions` | the control actions in order with their readings |
| `vm` | `lease`, `spec`, `stop` | the VM of a VFIO lease |
| `calibrate` | `samples`, `edges`, `measure`, global terms | `<state>/calibration.json` |
| `launch`, `works`, `stop` | `Launch` fields, `machine`; `name` | launches in cgroups, here or on the peer serving `machine` |
| `agent` | agent settings | the node agent, one JSON line per heartbeat |
| `control-plane` | `passes` | polylogy-kube reconcile passes |

## Routes

One `#[offload]` route serves both APIs in `wasm-direct gateway`:

- `/polylogy/v1`: identity, `graph`, `cluster`, `devices`, `place`,
  `leases[/<id>[/renew|/release|/vm]]`, `actions`, `works[/<name>]`,
  `calibration`, `agent/view`, `agent/sync`;
- `/api`, `/apis`, `/version`, `/healthz`, `/livez`, `/readyz`, `/openapi`:
  the Kubernetes API of polylogy-kube over `<state>/kube`.

## Configuration

`/etc/polylogy/config.json` holds every crate's fields: `state` and the
control fields, `snmp`, `kube`, and these:

```json
{
  "peers": ["10.38.36.5:9180"],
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
