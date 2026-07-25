# IPv6 Diagnostic Terminal-State Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: terminal diagnosis and immutable collection
- Status: Round 40 closed; IPv6 isolated; fresh oracle handed off unread
- Start UTC: `2026-07-25T01:19:01Z`
- Start monotonic time: `1025918.15 s`
- End UTC: `2026-07-25T01:41:16Z`
- End monotonic time: `1027252.74 s`
- Total coding charged: `1223.96 s`
- Exempt experiment runtime: direction diagnostic `2101.04 s`; version-ten prefreeze oracle pending backed collection
- Background workload handed off: yes
- Background result access deferred to a later round: yes
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: interval 1 started at `2026-07-25T01:20:52Z`, local monotonic `1026028.78 s`, and stopped at `2026-07-25T01:41:16Z`, local monotonic `1027252.74 s`; stop-new-work `1029508.78 s`; hard stop `1029628.78 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-40-20260725`, 884 files, 61 megabytes, build output excluded
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 40 will create its mandatory backup before one combined observation of
the handed-off supervisor and child process states. That single observation
will determine the safe terminal action; it will not be followed by idle
polling. Capture files remain unread until the diagnostic process tree is
terminal. Every TODO and milestone remains unchecked and final review remains
`0/8`.

The mandatory backup completed before every Round 40 read of process or capture
state and before every new modification, deployment, or analysis action. It
contains 884 governing files totaling 61 megabytes, with build output excluded.

The first combined process-state observation used a malformed unsupported `ps`
column and returned no process state. Its corrected replacement showed PID
`1273` in terminal zombie state with no child process. The capture directory
contained `complete`; both tcpdump children had exit status zero. A 17-entry
remote manifest was created and verified, one transfer preserved the directory
under `evidence/staging/round40-v6diag-capture-01`, and every local entry
verified byte-for-byte.

The capture began at `2026-07-25T00:40:37Z`, local Pod uptime
`21757503.27 s`, and completed at `2026-07-25T01:15:38Z`, local Pod uptime
`21759604.31 s`, for exact exempt runtime `2101.04 s`. It captured zero inbound
IPv6 frames and three outbound IPv6 frames with zero kernel drop. Every frame
was an ICMPv6 Router Solicitation from the client's kernel-generated link-local
address to `ff02::2`, with hop limit 255 and the client link-address option.
The frames occurred at `00:43:16.829004Z`, `00:53:06.653034Z`, and
`01:12:13.533006Z`. This directly identifies the rejected traffic as
client-originated IPv6 control traffic, not application or storage traffic.
No performance value was read or bound.

Round 40 started coding and debugging interval 1 at
`2026-07-25T01:20:52Z`, local monotonic `1026028.78 s`, before adding a
no-volume, exact-node admission probe that disables IPv6 inside the Pod network
namespace before the analytical client starts. The interval stops new work at
`1029508.78 s` and has a hard stop at `1029628.78 s`.

The nonprivileged NET_ADMIN probe failed before mutation because its network
namespace sysctl files were not writable. A second no-volume exact-node probe
used a short privileged init container to disable IPv6 and then handed control
to an unprivileged, capability-free main container. It admitted all three
disable flags at one, zero eth0 IPv6 address or route, exact Control Plane
placement, readiness, and zero restarts. Both diagnostic probes were removed.

The bounded source repair added exact client Pod identity, live interface
identity, prefreeze-oracle client identity, and client runtime-image identity
to every measurement transition. Evidence tests passed 55/55, client tests
passed 14/14, and the full workspace passed 95/95. The exact version-ten
client image was imported only into the permitted Control Plane runtime. The
temporary loader was then removed. The final no-volume client is UID
`ca47d009-97ec-421f-8008-a6a632c55a79`, PodIP `10.48.27.118`, on the
exact Control Plane node, with image identity
`sha256:71309ef9ade680a93a5a230e7fafae60a7ef7203880a701481914eba233f48c9`.
Its init and main containers have zero restarts; `eth0` is ifindex 320, all
IPv6 disable flags are one, no eth0 IPv6 address exists, and the direct route
to `10.48.87.40` retains effective MTU 1450.

The predecessor active evidence root was moved without deletion to
`evidence/rejected-active-round35-after-ipv6-isolation`. A fresh zero-prefix
root now contains only the four registered static controls. The template and
route documents bind the new client identity and the environment control binds
its exact image reference and runtime identity. Six local/remote control and
launcher files matched byte-for-byte.

Exactly one non-measured oracle
`prefreeze-oracle-r09-v10-a01` was launched at
`2026-07-25T01:40:10Z` as background PID `2419`. Its no-replacement output
is registered directly under the fresh evidence root. Round 40 read no later
process state, stream, output, value, or runtime. Collection is deferred until
a new round creates its mandatory backup. Coding stopped at `2026-07-25T01:41:16Z`, local
monotonic `1027252.74 s`, charging `1223.96 s`, below the
independent 3,600-second ceiling. Every TODO and milestone remains unchecked,
the paper remains incomplete, and final completed-PDF review remains `0/8`.
