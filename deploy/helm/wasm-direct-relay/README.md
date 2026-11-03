# wasm-direct-relay

Deploy the generic token/key relay as an independent Helm release. Applications
reuse its Service or public Ingress address. Each Bearer token selects a namespace,
and each key selects a registered backend within that namespace. The caller owns
the token's meaning and lifecycle.

The chart runs one Deployment with a wasm-direct gateway container and a PolyASM
guest image volume. The guest links the shard and raft libraries. Both images use
the `latest` tag.

An authenticated `POST /remote?handoff=<encoded-key>` asks the registered backend
to open its successor WebSocket. HTTP 200 acknowledges that notification. The
successor becomes current after its registration commits, while the predecessor
finishes its admitted requests. The backend consumes binary packet kind 6 with
request ID 0 and an empty payload through its existing registration owner.

The Pod's `preStop` hook calls the internal readiness listener's `/drain` route.
Departure commits the remaining membership, requests successor registrations,
and settles the previous sessions and request queues before returning HTTP 200.
`termination.graceSeconds` supplies the Pod termination allowance.

| Values | Purpose |
| --- | --- |
| `enabled`, `replicaCount` | Deployment selection and Pod count |
| `image.runtime`, `image.guest` | Gateway and guest images |
| `runtime` | Gateway execution and existing gateway CLI arguments |
| `relay` | Owner endpoint, session port, token and key bounds |
| `cluster` | Peer discovery, replication, request queues, heartbeat and election intervals |
| `termination.graceSeconds` | Pod allowance for committed departure and request completion |
| `persistence` | Memory-backed records or one shared PVC |
| `ingress` | Public hostname, IngressClass and certificate |
| `resources`, `nodeSelector`, `tolerations`, `affinity` | Pod placement and resources |

The public Ingress forwards requests directly to the relay Service. Consumers
retain their own account management and backend selection. The console's
`relayServiceName` and `relayServicePort` reference this same independent Service.

`runtime.extraArgs` forwards each entry as one gateway command-line argument.
The installed gateway exposes `--addr`, `--backlog` and `--max-local-threads`
for its HTTP listener and workers. `runtime.httpPort` and `runtime.workers`
already supply the address and worker arguments.

