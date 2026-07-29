# Security boundaries

A WebAssembly sandbox is only one boundary. Isolation is a stack of explicit
boundaries, not a runtime label.

## The stack (slide 24)

1. **Runtime isolation** — bounds-checked linear memory, validated control flow
2. **Limited host capabilities** — explicit host functions only: read the
   selected dataset, emit a result. The module sees nothing beyond what the
   embedding runtime links — see the log-filter module's surface in
   `scenarios/log-filter-http-server/src/lib.rs`
3. **Kubernetes policy** — RBAC, NetworkPolicy, Pod Security, CPU/memory limits

**Deny by policy:** raw block device · host file system · arbitrary network ·
Kubernetes API.

## How the manifests implement it

| Boundary | Manifest |
|---|---|
| Namespace ownership + Pod Security `restricted` | `manifests/00-namespace.yaml` |
| No API token for the data plane | `manifests/08-serviceaccount.yaml` (+ Deployment `automountServiceAccountToken: false`) |
| Optional API access: one `get` verb on one named ConfigMap, for a separate controller identity | `manifests/09-rbac-registry-reader.yaml` |
| Linux privilege removed before Wasm starts (non-root, no escalation, read-only root FS, all capabilities dropped, RuntimeDefault seccomp) | `manifests/03-deployment.yaml` |
| Default-deny networking, then exactly one ingress edge from the Gateway data plane | `manifests/10-…`, `manifests/11-…` |
| Time, memory, and result size as explicit budgets (2 s · 1 Gi · 64 Mi · 2 CPU; over budget → terminate) | `manifests/03-deployment.yaml` |
| Unsafe configuration rejected at apply time (CEL) | `manifests/12-validatingadmissionpolicy.yaml` |
| Request admission: unbound source → 403 before the runtime starts | gateway behavior, `api/API.md` |

## The boundary not yet crossed (slide 31)

Current assumption: **trusted cluster operator.**

| Inside today | Outside · not proven |
|---|---|
| Operator-approved module | Arbitrary tenant uploads |
| One bound dataset: `/data` | Module signing and revocation |
| Explicit host functions | Cross-tenant isolation |
| Result-only response | Safe capability admission |

Not claimed yet: arbitrary tenant modules, supply-chain trust, cross-tenant
isolation. **Do not expose arbitrary tenant uploads yet.**
