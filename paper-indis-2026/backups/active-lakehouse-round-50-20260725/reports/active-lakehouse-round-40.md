# Active Lakehouse Campaign --- Round 40

Round 40 opened only after Round 39 observed the handed-off capture supervisor
once and left it unread. Its mandatory backup preceded every process or capture
read.

The supervisor was terminal rather than executing: the corrected process-state
observation showed PID `1273` as a zombie with no child process. The capture's
`complete` marker was present and both directional tcpdump children recorded
exit status zero. A 17-entry remote manifest and one transfer preserved the
complete directory, and every entry verified locally.

Across `2101.04 s`, the inbound pcap contained no IPv6 frame and the outbound
pcap contained three, with zero kernel drop in both directions. All three were
ICMPv6 Router Solicitations from the analytical client's kernel-generated
link-local address to `ff02::2`. This identifies the Round 35 warm-up rejection
class as client-originated IPv6 control traffic. It is unrelated to the S3 and
Result Return application flows and remains forbidden by the strict all-frame
measurement contract.

The next admission action is a no-volume Pod-network-namespace isolation probe
on the exact permitted Control Plane node. It must disable IPv6 before the
analytical client starts, leave no `eth0` IPv6 address, and admit the unchanged
strict oracle before any new opening or freeze. No performance value has been
read or bound. Every TODO and milestone remains unchecked and final review
remains `0/8`.

The exact-node probe admitted a short privileged init container that disabled
IPv6 before an unprivileged main container began. The final analytical client
then reproduced the same state with no volume: UID
`ca47d009-97ec-421f-8008-a6a632c55a79`, PodIP `10.48.27.118`, `eth0`
ifindex 320, zero IPv6 address, and zero restarts. The exact A100 runtime
remains UID `478c9663-da97-4d73-baf2-ce30c2c6b900` at `10.48.87.40`,
ready with zero restarts.

The complete predecessor active root was preserved recoverably. The fresh
lineage contains only four static controls, all copied byte-identically to the
new client together with the new identity template. One non-measured oracle
`prefreeze-oracle-r09-v10-a01` was acknowledged as background PID `2419`
at `2026-07-25T01:40:10Z`. No subsequent state, log, output, value, or runtime
was read. Round 40 closed at `2026-07-25T01:41:16Z`, local monotonic
`1027252.74 s`, charging `1223.96 s`. Every TODO and milestone
remains unchecked and final review remains `0/8`.
