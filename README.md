# Running Wasm Inside Your Storage Cluster with CSI and Gateway API

**KubeCon + CloudNativeCon Japan 2026 · Data Processing + Storage · Intermediate**
Ho Kim · SangJoon Park (GIST)

This branch is a self-contained distillation of the session deck
(`presentations/cdl-v1r14.pptx`). Everything here appears in, or is directly
referenced by, the presentation. Nothing else from the research tree is included.

## The motivation in one measurement

| | |
|---|---|
| Raw log input | **29.61 GiB** |
| Filtered result returned | **6.64 MiB** |

Move the operation, not the dataset. Deploy a portable WebAssembly module next
to the storage gateway, give it a deliberately limited host interface, and
return only the result to the application.

## The architecture in one sentence

> Gateway API routes. CSI attaches. Project code composes. Wasm executes.

A request crosses five boundaries:

1. **ROUTE** — an HTTPRoute maps the request to the storage gateway
2. **VALIDATE** — caller + operation admission check
3. **BIND** — resolve the dataset reference and mounted volume
4. **EXECUTE** — run WebAssembly through limited host capabilities
5. **RETURN** — send only the filtered result to the application

No standard is asked to do a job it does not own: Gateway API owns request
entry and routing, the Container Storage Interface owns volume lifecycle and
attachment, and project-owned code supplies the missing composition — dataset,
operation, execution target, authorization, result return.

## Repository map

| Path | What it is | Source |
|---|---|---|
| `presentations/cdl-v1r14.pptx` | The session deck (final revision) | this talk |
| `manifests/00–12*.yaml` | The reference deployment shown on slides 13–29, completed into applyable YAML | distilled from the deck |
| `helm/values.yaml` | The one values file that wires storage, network, and operation (slide 23) | distilled from the deck |
| `api/API.md` | Project API request/response contract and the client call | distilled from the deck |
| `docs/RESULTS.md` | Measurement topology and the two results | distilled from the deck |
| `docs/SECURITY.md` | The security boundary stack and what is *not* claimed yet | distilled from the deck |
| `docs/OPERATIONS.md` | Failure map, observability, module rollout | distilled from the deck |
| `crates/` | The full first-party implementation: `wasm-direct` (gateway · pipe · bench), `wasm-direct-core` (ePipe elements, eDMA, runtimes), `wasm-direct-http`, plugins, bindgen, and friends | latest CDL (`journal/epipe-over-cxl`, working tree) |
| `contrib/`, `services/`, `ebpf/`, `models/`, `hack/` | Remaining workspace members and helper scripts, included so the workspace manifest resolves as-is | latest CDL |
| `3rd/` | Vendored dependencies as git submodules (`wasmtime`, `aws-sign-v4`) pinned by gitlink | latest CDL |
| `scenarios/log-filter-*` | The deck's log-filter operation, ported to the current epipe/http API: pipeline library, HTTP module (`/scenario/log-filter/{native,wasm}`), and the client-side baseline | latest CDL (`journal/epipe-over-cxl`) |
| `demo/` | `run-pipe.sh` and `run-gateway.sh` — verified end-to-end demos — and `VERIFIED.md`, the recorded runs | this branch |

Current CDL uses **wasm32-unknown-unknown modules and eDMA only** — there is
no WASI/component interface in the execution path.

## Building

This branch is a self-contained source tree; every demo package builds from
it directly (verified — see `demo/VERIFIED.md`):

WAMR is not used in this talk: modules run under the gateway's embedded
wasmtime, and the WAMR-specific crates and submodule are excluded.

```console
$ git submodule update --init 3rd/aws-sign-v4 3rd/wasmtime
$ sudo sysctl vm.nr_hugepages=128   # eDMA HugeTLB pools
$ cargo build --locked -p wasm-direct
$ demo/run-gateway.sh               # or demo/run-pipe.sh
```

## Verified working demo

`demo/run-pipe.sh` verifies the deck's log-filter operation as a
native ePipe pipeline (`filesrc ! grep ! interpolate ! filesink`, output
byte-identical to `grep ERROR`), and `demo/run-gateway.sh` runs the deck's
client call end to end: the ported module served by
`wasm-direct gateway --edma-kind io-uring`, with
`POST /scenario/log-filter/{native,wasm}` (file-bound and chunked-body)
all returning byte-identical results. Prerequisite:
`sudo sysctl vm.nr_hugepages=128` (eDMA pools use locked HugeTLB mappings);
details and required parent-tree changes in `demo/VERIFIED.md`.

## Operator workflow (slides 10–11)

1. **INSTALL** — one Helm release expands into StorageClass + PVC, Deployment +
   Service, Gateway + HTTPRoute, Policy + status
2. **BIND DATA** — a PersistentVolumeClaim binds to a Rook-managed Ceph volume
3. **PUBLISH** — Gateway API provides the stable HTTP endpoint and route policy
4. **OPERATE** — ordinary rollout, health, and network-policy tools

Applications keep familiar APIs; operators keep Kubernetes resources.

## Takeaways (slide 38)

1. Contracts make offload operable — not automatic.
2. Project code owns dataset-to-operation composition.
3. The win is returning results instead of raw inputs.

**Questions for the community**

1. Which API should own the source-to-operation binding?
2. How should placement express storage proximity?
3. Which capabilities are safe for tenants?

## Links

- Project source: <https://github.com/HoKim98/Connected-Data-Lake>
- Session feedback: Sessionize · 1193296
