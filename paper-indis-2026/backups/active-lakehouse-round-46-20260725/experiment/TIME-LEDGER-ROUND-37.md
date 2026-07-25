# IPv6 Flow-Isolation Recovery Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: rejected-campaign recovery
- Status: Round 37 closed; direction capture and diagnostic oracle handed off unread
- Start UTC: `2026-07-25T00:20:58Z`
- Start monotonic time: `1022434.65 s`
- End UTC: `2026-07-25T00:41:46Z`
- End monotonic time: `1023682.51 s`
- Total coding charged: `1093.30 s`
- Exempt experiment runtime: direction capture and diagnostic oracle launched; exact runtime and output unread
- Background workload handed off: yes
- Background result access deferred to a later round: yes
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: interval 1 ran from `2026-07-25T00:23:32Z`, local monotonic `1022589.21 s`, through `2026-07-25T00:41:46Z`, local monotonic `1023682.51 s`
- Stop-new-work boundary: local monotonic `1026069.21 s`
- Hard-stop boundary: local monotonic `1026189.21 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-37-20260725`, 870 files, 61 megabytes, completed before every Round 37 cluster observation, source modification, deployment, or diagnostic launch
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 37 created its mandatory backup before every new cluster observation,
source modification, deployment, or diagnostic launch. It will isolate
the unrelated IPv6 frame that invalidated Round 35, preserve every rejected
artifact, and establish a fresh zero-prefix lineage before any new measurement.
No rejected performance value may enter analysis or the manuscript.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.

The first non-measured isolation probe was pinned to the exact permitted
Control Plane node and requested pod-level IPv6 sysctls before any application
container could start. Kubernetes rejected the pod with `SysctlForbidden`
because `net.ipv6.conf.all.disable_ipv6` is not allowlisted. The failed probe
executed no workload, produced no performance value, and cannot support a
measurement claim. It establishes that declarative pod-level sysctls are not
an available isolation mechanism in this namespace. The strict packet gate
remains unchanged: IPv6 traffic is neither hidden nor reclassified.

The first direction-diagnostic Pod was also rejected before execution because
the existing rejected-lineage client still reserved four CPUs on the exact
Control Plane node. A process inspection showed no campaign, oracle, or client
workload running there. The already preserved rejected evidence and deployment
manifest make that stale Pod recoverable, so only the exact old client and the
failed diagnostic Pod were deleted. No storage Pod, PVC, or dataset changed.

The replacement non-measured diagnostic is Running and ready on exact Control
Plane node `00000000-0000-0000-0000-ac1f6bc7c432`, with UID
`e04b8ae6-78f0-4216-9e92-4eebe9040eed` and PodIP `10.48.27.209`. Its client and
capture containers share the Pod network namespace. The capture image is bound
by runtime identity
`harbor.mobilex.kr/docker.io/nicolaka/netshoot@sha256:a20c2531bf35436ed3766cd6cfe89d352b050ccc4d7005ce6400adf97503da1b`;
the local deployment now names that digest with `imagePullPolicy: Never`. The
unchanged storage runtime remains UID `478c9663-da97-4d73-baf2-ce30c2c6b900`,
PodIP `10.48.87.40`, ready with zero restarts on exact A100 node
`2faafb35-ff5c-03d8-1000-cb99fc9dfac0`.

After a shell syntax check, the diagnostic started non-promiscuous, full-snaplen
IPv6-only captures for inbound and outbound `eth0` traffic as one 2,100-second
background supervisor, PID `1273`. It then started one non-measured Q6 oracle
replay, `r37-v6diag-oracle-01`, as PID `1286` in the same Pod network
namespace. The controller observed the capture launch immediately after
`2026-07-25T00:40:29Z`, local monotonic `1023606.33 s`. Round 37 read no
subsequent process state, log, pcap, oracle artifact, value, or exact runtime.
All collection and interpretation are deferred until a later round creates its
mandatory backup.

Coding interval 1 stopped at `2026-07-25T00:41:46Z`, local monotonic
`1023682.51 s`, charging `1093.30 s`, below the independent 3,600-second
code-only ceiling. Experiment runtime remains exempt. Every milestone and TODO
remains unchecked, the paper remains incomplete, and final review remains
`0/8`.
