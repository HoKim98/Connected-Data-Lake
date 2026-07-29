# Operations

## Failure map (slide 32)

Start with resource status; enter project logs only after the boundary is
healthy.

| Boundary | Signal | What it means | First check |
|---|---|---|---|
| Route | `Accepted=False` | listener rejected it | parentRef / hostname |
| Backend | `ResolvedRefs=False` | Service or port missing | backendRef |
| Storage | `PVC=Pending` | CSI cannot bind | StorageClass / events |
| Runtime | `Pod Ready=False` | module or policy failed | logs / probes |

Route status is observed on the HTTPRoute itself:

```console
$ kubectl get httproute
NAME                ACCEPTED
log-filter          True
```

`status.parents[].conditions` carries `Accepted` and `ResolvedRefs`; when
either is false, its reason usually identifies the first useful debugging step.

## Observability (slide 33)

Metrics follow the same boundaries as the request; a shared request ID connects
route, source, operation, and result.

| Stage | Metric |
|---|---|
| NETWORK | `route_accept_total` |
| STORAGE | `source_bind_seconds` |
| RUNTIME | `operation_seconds` |
| RETURN | `result_bytes` |

Observe the contract boundaries, not only the final latency.

## Module rollout (slide 34)

A module update is a reference change — not a data migration.

1. **PIN** — digest A
2. **CANARY** — digest B · 10 %
3. **COMPARE** — latency · errors
4. **PROMOTE** — digest B · 100 %

Rollback = restore digest A. The input volume never moves. Tags are convenient
labels, but they can move; a digest identifies exact content, which makes a
deployment diff reviewable and a benchmark reproducible.
