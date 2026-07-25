# KubeCon Japan 2026 — 25-minute speaker script

This script is separate so the 19 original v1r8 slides and their notes remain untouched.

## Slide 1 — Running Wasm Inside Your Storage Cluster with CSI and Gateway API

Hello, KubeCon Japan. I am Ho Kim. Today I will show how familiar Kubernetes contracts can expose programmable execution inside a storage cluster. The goal is not a new Kubernetes. The goal is a capability that operators can deploy, route, secure, and inspect in familiar ways.

## Slide 2 — We are cloud-native plumbers—with a research habit.

My work sits between systems research and cloud-native engineering. Research asks whether a result is reproducible. Kubernetes practitioners ask whether a system can be deployed, upgraded, governed, and debugged. This talk joins those questions instead of choosing only one.

## Slide 3 — Ho Kim will present this session.

I will present this session. The focus is the Kubernetes engineering path: how storage is bound, how operations are published, where policy is enforced, and what the benchmark and remaining security boundary actually show.

## Slide 4 — Move the operation, not the dataset.

Start with the motivating number. One selective operation consumed about thirty gibibytes of source input and returned only a few mebibytes. The exact source is not the lesson. The large gap between input and useful result is the lesson.

## Slide 5 — Storage is fast. Moving 30 GiB is not.

The usual application path downloads every byte, then throws most of those bytes away. Faster storage does not remove that network cost. When the application needs only a small derived result, movement can dominate an otherwise cheap operation.

## Slide 6 — Every shortcut trades away something.

We explored three common shortcuts. Client-side transformation stays portable, but all input still moves. Remote Direct Memory Access moves bytes faster, but adds a hardware-specific path. Fixed query pushdown stays close to data, but limits what users can express.

## Slide 7 — Move the function. Return only the result.

Our third path moves a small WebAssembly module toward the data. A storage-gateway Pod executes an approved operation against a read-only volume. The application receives only the result. The module moves; the large source does not.

## Slide 8 — Kubernetes turns the idea into an operable system.

Here is the complete cloud-native shape. Gateway API accepts the request. A Service selects gateway Pods. CSI attaches a Rook-managed Ceph volume. Cilium provides cluster networking and policy. Project code validates and composes the missing source-to-operation relationship.

## Slide 9 — One request crosses five boundaries.

One request crosses five explicit boundaries: route, validate, bind, execute, and return. This decomposition is important. Each step has a different owner, a different failure signal, and a different place where policy can stop the request.

## Slide 10 — Gateway API routes. CSI attaches. Project code composes.

We deliberately keep each standard inside its contract. Gateway API owns entry and routing. CSI owns volume lifecycle and attachment. Our code owns source, operation, and target composition. WebAssembly owns portable execution. No standard is stretched into an execution API.

## Slide 11 — The operator workflow stays declarative.

For operators, the workflow remains declarative. Install the package, bind a source volume, publish the endpoint, and then watch rollout, readiness, route conditions, and network flows. The following slides make that resource graph concrete, one object at a time.

## Slide 12 — One release becomes familiar Kubernetes objects.

One Helm release expands into ordinary Kubernetes objects. StorageClass and PersistentVolumeClaim describe storage. Deployment and Service describe the workload. Gateway and HTTPRoute describe entry. Policy and status describe governance and operation. The innovation lives inside this familiar control loop.

## Slide 13 — The capability begins with an ownership boundary.

We begin with a namespace because it creates ownership and policy scope before any Pod exists. The Pod Security admission label selects the restricted profile. The remaining label groups the capability so policy, inventory, and tooling can recognize it consistently.

## Slide 14 — StorageClass selects the CSI provisioning path.

StorageClass selects the Container Storage Interface provisioning path. Here the provisioner belongs to Rook-managed Ceph. A claim asks for capacity using this class, and the CSI driver performs provisioning and attachment. The project never needs Ceph-specific client logic.

## Slide 15 — CSI mounts the dataset read-only at /data.

The claim and Pod contract is intentionally ordinary. The PersistentVolumeClaim asks for storage. The gateway Pod references that claim and mounts it read-only at slash data. Kubernetes and CSI handle lifecycle; the gateway sees a filesystem path and nothing more.

## Slide 16 — Deployment makes the storage gateway reconcilable.

Deployment makes the gateway a reconciled workload. Two replicas are desired, readiness tells Kubernetes which replicas can receive traffic, and a failed Pod is replaced automatically. We are reusing the same rollout mechanics as any stateless service around a stateful mount.

## Slide 17 — Service gives every replica one stable backend.

Service gives those changing replicas one stable backend name. HTTPRoute targets the Service on port nine thousand, not a particular Pod. Endpoint selection remains a Kubernetes concern, so scaling or replacing the gateway does not change the client-facing contract.

## Slide 18 — Gateway owns the listener—not the operation.

Gateway owns the platform listener. This example asks a Cilium GatewayClass for an HTTPS listener, terminates Transport Layer Security with a referenced certificate, and provides the attachment point for routes. It does not know which WebAssembly operation will run.

## Slide 19 — HTTPRoute publishes the operation endpoint.

HTTPRoute publishes one stable operation prefix and forwards it to the storage-gateway Service. The route contains only host, path, and backend information. Source binding, operation admission, and dispatch remain behind the Service, where the project can validate them explicitly.

## Slide 20 — Conditions tell us whether routing really exists.

A manifest is only intent, so we inspect status. Accepted means the listener accepted the route. ResolvedRefs means the referenced backend exists and is valid. When either condition is false, its reason usually identifies the first useful debugging step.

## Slide 21 — The request names a source and a registered operation.

The client contract is deliberately small. A request names one bound source, one registered operation, and parameters. A successful response streams the result and exposes stable metadata. Storage layout and module filenames stay hidden behind operator-controlled references.

## Slide 22 — A ConfigMap makes approved operations declarative.

The operation registry is a ConfigMap in this reference deployment. Each entry maps a stable operation reference to a module path, a bound source root, and explicit budgets. An unknown reference is rejected before the runtime starts. A future custom resource could preserve the same contract.

## Slide 23 — An init container pulls the module before startup.

The WebAssembly module arrives through an Open Container Initiative artifact flow. An init container pulls it before the gateway starts, places it in a shared empty directory, and the gateway mounts that directory read-only. Delivery becomes visible in normal Pod startup status.

## Slide 24 — A digest makes the module version unambiguous.

Tags are convenient labels, but they can move. A digest identifies exact content. Pinning the module by digest makes a deployment diff reviewable and a benchmark reproducible. Operators can still publish friendly versions while the running Pod consumes an immutable reference.

## Slide 25 — One values file wires storage, network, and operation.

Helm keeps the operator experience boring. One values file selects the storage class, source claim, GatewayClass, hostname, operation reference, and policy switches. A normal upgrade produces a resource diff, and Kubernetes controllers converge the cluster toward that declared state.

## Slide 26 — A WebAssembly sandbox is only one boundary.

WebAssembly is only the inner sandbox. The complete boundary also includes limited host functions, read-only source access, Pod Security, Linux process restrictions, resource limits, Role-Based Access Control, and network policy. Isolation is a stack of explicit controls, not a runtime label.

## Slide 27 — The gateway starts without a Kubernetes API token.

The data-plane gateway does not need a Kubernetes API token, so we disable automatic token mounting on both the ServiceAccount and Pod template. This removes accidental cluster authority. Files and network paths needed for execution remain explicit and independently reviewable.

## Slide 28 — Optional API access stays resource-scoped.

If a controller must read the operation registry, it uses a separate ServiceAccount. This Role grants exactly one get verb on one named ConfigMap. The RoleBinding connects only that controller identity. The data-plane gateway still receives no API permission.

## Slide 29 — Linux privilege is removed before Wasm starts.

The container boundary removes ambient Linux privilege before any module runs. The process is non-root, privilege escalation is disabled, the root filesystem is read-only, all capabilities are dropped, and the default seccomp profile filters system calls. WebAssembly then runs inside that hardened process.

## Slide 30 — Default-deny turns accidental networking into an error.

Network isolation begins with default deny. Empty ingress and egress lists mean no traffic is allowed until another policy adds an edge. With Cilium enforcing the graph, accidental connectivity becomes an observable failure instead of an invisible dependency.

## Slide 31 — Only the Gateway data plane may call the backend.

We then add one ingress edge: traffic from the Gateway data-plane namespace to the storage-gateway Pods on port nine thousand. Requests from other namespaces remain denied. Gateway API publishes the logical route, while NetworkPolicy constrains the actual network path.

## Slide 32 — Time, memory, and result size are explicit budgets.

User-defined does not mean unlimited. The container has CPU and memory limits, and project flags set maximum execution time and maximum result size. When an operation crosses a budget, the gateway terminates it and returns a controlled error instead of exhausting the node.

## Slide 33 — Admission rejects an unsafe gateway before scheduling.

Validating Admission Policy moves configuration checks to apply time. The example requires every gateway container to run as non-root. A binding activates denial. Unsafe configuration is rejected before scheduling, making the policy failure visible to the operator rather than becoming runtime risk.

## Slide 34 — The gateway rejects an unbound source before Wasm runs.

Request admission adds a project-owned boundary. A source reference must resolve to the mounted claim, and the operation must exist in the registry. An attempt to name an unbound host path receives a forbidden response, and the WebAssembly runtime never starts.

## Slide 35 — Untrusted multi-tenancy remains outside.

This is the boundary we have not crossed. Today we trust the cluster operator and approved module publisher. We do not claim arbitrary tenant uploads, signing and revocation, cross-tenant isolation, or safe capability admission. Hostile multi-tenancy remains future work, not a hidden promise.

## Slide 36 — Four conditions locate most failures.

When something fails, start with the boundary status. Accepted false points to the listener or hostname. ResolvedRefs false points to the Service. A pending claim points to CSI events. A not-ready Pod points to startup, module delivery, probes, or policy.

## Slide 37 — Metrics follow the same boundaries as the request.

Metrics should follow the same boundaries as the request. Route acceptance, source binding, operation duration, and result bytes answer different questions. A shared request identifier connects them. This prevents one final latency number from hiding where time or failure actually occurred.

## Slide 38 — A module update is a reference change—not a data migration.

A module rollout changes an immutable reference, not the source volume. Pin digest A, send a small share to digest B, compare latency and errors, then promote or restore the old reference. Data stays in place throughout the rollout and rollback.

## Slide 39 — First, look at what we actually measured.

Now the benchmark. The client and gateway ran on separate nodes, with source data on Rook-managed Ceph. We repeated each condition one hundred times using the same large input and the same registered selective transform. The reported transfer is client-facing, not internal storage traffic.

## Slide 40 — 29.61 GiB became 6.64 MiB.

Client-side processing transferred the full twenty-nine point six one gibibytes. Gateway-side execution returned six point six four mebibytes. That is about ninety-nine point nine eight percent less client-facing transfer. The important result is not the file type; it is result selectivity.

## Slide 41 — Offload cut elapsed time. Native still led.

Elapsed time tells a second story. Client-side processing took forty-six point nine eight seconds. WebAssembly offload took twenty-five point six two seconds, about forty-five percent faster. Native Rust took fifteen point four five seconds, so sandbox overhead remains real. These results describe one selective workload, not universal acceleration.

## Slide 42 — Three conclusions. Three questions for the community.

Three conclusions remain. Standard contracts make offload operable, but not automatic. Project code must own source-to-operation composition. The gain comes from returning results instead of raw inputs. The community questions are API ownership, proximity-aware placement, and safe tenant capabilities.

## Slide 43 — Q&A

Thank you. Please ask about the Kubernetes contracts, the dead ends, benchmark scope, or the security boundary. The project source and session feedback codes are on this slide. I hope you will challenge the design and help choose what we build next.
