# wasm-direct-relay

Deploy the generic token/key relay as an independent Helm release. Applications
reuse its Service or public Ingress address. Each Bearer token selects a namespace,
and each key selects a registered backend within that namespace. The caller owns
the token's meaning and lifecycle.

The chart runs one Deployment with a wasm-direct gateway container and a PolyASM
guest image volume. The guest links the shard and raft libraries. Both images use
the `latest` tag.

| Values | Purpose |
| --- | --- |
| `enabled`, `replicaCount` | Deployment selection and Pod count |
| `image.runtime`, `image.guest` | Gateway and guest images |
| `runtime` | Gateway execution and existing gateway CLI arguments |
| `relay` | Owner endpoint, session port, token and key bounds |
| `cluster` | Peer discovery, replication, request queues, heartbeat and election intervals |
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

Traffic restrictions require gateway inputs for route-specific HTTP 405,
connection duration, transfer bytes and bandwidth. These inputs remain the
gateway prerequisite for D28 in the
[controller status](../../../../crates/wasm-direct-controller/STATUS.md).
The chart can forward each restriction once the executing gateway supplies its
argument and enforcement behavior.
