# Physical placement-crossover feasibility audit

Date: 2026-07-22 UTC  
Decision: **conditional GO; the core experiment is authorized and preflight is pending**

## Decision

Three physically distinct roles are available for the Connectable-to-Connected
placement crossover:

| Role | Assigned endpoint | Physical system | Function |
|---|---|---|---|
| `H` | `datax-u2-1-b`, `10.38.36.88` | Supermicro SYS-220BT-DNTR | Remote data holder |
| `G` | `benchmark_client`, `10.32.249.135` | Supermicro SYS-1029U-TN10RT | Fixed gateway/execution node and co-located holder |
| `C` | `benchmark_server`, `10.32.180.167` | QuantaGrid D52G-4U host-network Docker container | Physically separate client |

The complete 2x2 can therefore be executed without using the opaque
`/mnt/netai` NFS service as paper evidence:

1. co-located placement with **client execution** (the predecessor's
   `compute-pulls-data` condition): `G` reads its local copy and sends the
   complete dataset to `C`, where the data operation executes;
2. remote placement with **client execution** (`compute-pulls-data`): `H`
   sends the complete dataset to `G`; `G` relays it to `C`, where the data
   operation executes;
3. co-located placement with **gateway execution** (the predecessor's
   `data operation offloading` condition): `G` reads and filters its local
   copy and sends only the result to `C`; and
4. remote placement with **gateway execution** (`data operation offloading`):
   `H` sends the complete dataset to `G`; `G` filters it and sends only the
   result to `C`.

This directly crosses the two predecessor factors while keeping the gateway
and client fixed: Connectable data placement is co-located or remote, and the
Connected data operation executes at the client or gateway.

The core run is authorized but is not yet ready: TCP reachability on the chosen
experiment ports, process exclusivity, frozen binary identity, and counter
snapshots remain preflight gates.  The current harness also performs a
full-file hash before each stream and thereby warms the page cache.  This does
not change the exact directional application-byte result, but it makes
duration and physical-storage-read interpretations invalid unless it is
removed or the resulting warm-cache regime is explicitly retained.

The NFS-only conclusion remains unchanged: `/mnt/netai` is suitable only for
a labelled remote-filesystem pilot.  Its endpoint does not independently
identify the physical node holding the backing blocks and is not needed for
the physical run above.

No Git command or `.git` access was used.  No binary or dataset was copied,
no experiment process was started, no cache was dropped, and no remote file
was written.  Remote commands in the final phase of this audit were strictly
read-only inventory, hash, filesystem, route, link, and privilege checks.

## Connected predicate and role binding

The Connected predecessor defines `in-storage-node` as user code executing on
the same node that holds the data without an additional network hop.  Its
experimental topology also distinguishes client, gateway/server, and storage
nodes.  The physical run binds those terms as follows:

- in a co-located gateway-execution cell, the gateway execution and dataset holder
  are both `G`;
- in a remote gateway-execution cell, execution remains on `G` while the dataset
  holder is `H`;
- the client is always `C`; and
- no pathname, container label, loopback endpoint, netns, or veth is accepted
  as a physical identity.

The harness's machine fingerprint is useful but insufficient on its own for
the host-network client container.  Every campaign must additionally record,
before and after the run:

- hostname and source address;
- `systemd-detect-virt`;
- DMI vendor and product;
- active physical-interface permanent MAC;
- kernel boot ID; and
- active bond slave and link-failure count.

`C` reports Docker virtualization but sees the QuantaGrid D52G-4U DMI identity
and the host's physical bond.  It is acceptable as the client process only
while it remains pinned to that physical host for the entire campaign.  Any
container restart, host migration, boot-ID change, source-address change, or
physical-interface change invalidates the affected block and stops the run.

## Dataset identity

`H` and `G` already hold independently stored copies of the same predecessor
dataset:

| Property | `H` | `G` |
|---|---|---|
| Path | `/opt/datasets/Thunderbird.log` | `/opt/datasets/Thunderbird.log` |
| Size | 31,788,301,041 bytes | 31,788,301,041 bytes |
| SHA-256 | `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289` | same |
| Owner | `h:h` | `kiss:kiss` |
| Mode | `0755` | `0755` |
| Filesystem | local ext4 | local ext4 |

The predecessor inventory also records the expected SHA-256 of the literal
`ERROR` output as
`256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`.
The physical harness must reproduce that result digest in all four cells.

Because both dataset files are owner-writable, every trial must open them
read-only, bind the preregistered size and digest, compare the digest computed
during the single input stream, and check size, inode, device, mtime, and ctime
before and after.  A full independent dataset hash is required immediately
before and after the campaign, not before every trial.

## Pre-read and cache-regime limitation

The current code prevents a single-pass cold-input interpretation:

- `serve_holder_once` calls `identify_file()` before `accept()`, then reads
  the file again while streaming from `H`; and
- the co-located branch of `serve_gateway_once` calls `identify_file()`,
  then `stream_local_input()` reads the same file again on `G`.

Consequences for non-primary measurements:

- every trial reads approximately 31.8 GB twice;
- the first read warms the page cache before the measured stream;
- remote and co-located timing boundaries include the identity pass in
  different places; and
- a preceding `drop_caches` cannot produce a cold streamed input.

The preferred repair is:

1. make expected input size and SHA-256 explicit command-line or immutable
   manifest inputs on `H`, `G`, and `C`;
2. send that preregistered identity in the protocol header without opening and
   scanning the file;
3. hash the bytes during the one and only measured input stream;
4. fail closed unless streamed byte count and digest equal the preregistered
   values;
5. compare file metadata before and after the stream; and
6. retain the full independent hash only as a pre-campaign and post-campaign
   validation step.

This repair is required before reporting duration, physical-device service
time, or a cold-storage result.  It is not required to establish the primary
exact `H->G` and `G->C` application-byte counts: those counts remain valid when
their endpoints and framing boundaries are explicit and byte conservation
passes.  If the pre-read remains, the campaign must record the stream as warm
cache and exclude duration from inference.

## Hardware and storage evidence

### `H`: remote holder

- Ubuntu kernel `6.17.0-35-generic`.
- Two Intel Xeon Silver 4310 sockets; 24 cores/48 threads; two NUMA nodes.
- Approximately 54 GiB memory and no swap.
- Dataset on ext4
  (`/dev/mapper/ubuntu--vg-ubuntu--lv`) backed by the Micron boot NVMe.
- 117,032,599,552 bytes free at the final inspection.
- Passwordless sudo is available to user `h`.

### `G`: fixed gateway and co-located holder

- Bare metal (`systemd-detect-virt=none`), kernel
  `6.14.0-35-generic`.
- Supermicro SYS-1029U-TN10RT with two Intel Xeon Bronze 3204 sockets,
  12 physical cores, and approximately 64 GiB memory.
- Dataset on local ext4 `/dev/nvme0n1p2`, an Intel
  SSDPE2KX010T8 NVMe.
- 415,025,520,640 bytes free at inspection.
- Passwordless sudo is available to user `kiss`.

### `C`: client

- Host-network Docker container on a QuantaGrid D52G-4U, kernel
  `6.17.0-29-generic`.
- Physical host exposes two Intel Xeon Gold 5118 sockets, 24 cores/48 threads,
  and approximately 128 GiB memory.
- No `/opt/datasets/Thunderbird.log` exists or is required on `C`.
- The container home is CephFS.  Result-file writes must remain outside the
  timed interval; a user-owned temporary output directory may be created
  during preflight.
- Passwordless sudo is available to user `user`.

The local data media differ: `H` uses a Micron boot NVMe behind LVM, while
`G` uses an Intel NVMe directly under ext4.  Thus duration cannot identify a
pure locality effect.  It estimates the total effect of these two realized
placement paths.  Duration is descriptive only and must not be used for a
hypothesis test.  The inferential result is limited to the exact two
directional transfer volumes and their 2x2 relation.

## Physical network paths

All three data-plane addresses are in `10.32.0.0/12`, and route lookup selects
the active bond directly rather than the default gateway:

- `H -> G`: `10.38.36.88 -> 10.32.249.135`;
- `G -> H`: `10.32.249.135 -> 10.38.36.88`; and
- `G <-> C`: `10.32.249.135 <-> 10.32.180.167`.

Mutual reachability has been observed, but TCP listeners on the selected
experiment ports have not yet been started or tested.

| Role | Bond | Active physical slave | Speed | MTU | Current link-failure count |
|---|---|---|---:|---:|---:|
| `H` | `bond0` | `eth0` | 100 Gb/s | 9000 | 0 |
| `G` | `master` | `enp216s0f0np0` | 100 Gb/s | 1500 | 4 |
| `C` | `master` | `enp94s0f0` | 1 Gb/s | 1500 | 0 |

The end-to-end path MTU must be treated as 1500 unless a read-only preflight
demonstrates otherwise.  No MTU change is required.

The 1-Gb/s client link is the lower bound for both client-execution cells
(the predecessor's `compute-pulls-data` condition).  Transferring
31,788,301,041 payload bytes takes
at least about 254.3 seconds at line rate before framing, TCP/IP, filtering, and
contention.  A timed pilot is therefore needed only to budget campaign wall
time and freeze a feasible number of repeated integrity blocks.  This
link-rate difference does not alter the exact byte-conservation question.
Duration remains descriptive and is excluded from treatment inference.

Any change in active bond slave, link state, source address, boot ID, or
link-failure count during a trial is a predeclared trial rejection.  The
current nonzero `G` failure count of four is a baseline, not a failure by
itself; only a delta is disqualifying.

## Counter plan

The experiment has two distinct boundaries:

1. storage holder to gateway/execution: `H -> G`; and
2. gateway/execution to client: `G -> C`.

They must never be combined into one unnamed “network” number.

Primary counters are the harness's directional application records:

- payload bytes;
- four-byte frame length plus payload plus terminal frame;
- frame count;
- streamed input and result SHA-256; and
- byte- and hash-conservation checks.

Physical corroboration must snapshot the active slave counters immediately
before and after each trial:

- `H/eth0` for the storage-to-execution boundary;
- `C/enp94s0f0` for the execution-to-client boundary; and
- `G/enp216s0f0np0` as an aggregate cross-check.

`H` observes only the experiment's remote-holder flow, while `C` observes
only the client flow; this endpoint placement separates the two physical
boundaries better than the aggregate `G` counter.  All NIC counters remain
host-wide and may include background traffic.  Each block therefore needs
same-duration pre- and post-idle windows.  A trial is rejected if nonexperiment
traffic exceeds a preregistered tolerance or if application conservation
fails.  Physical-interface deltas are corroborating measurements, not
substitutes for the exact application counters.

Use distinct fixed TCP ports for `H-G` and `G-C`, record actual local and peer
addresses, and capture TCP retransmission, RTT, and path-MTU evidence per
connection if the harness exposes `TCP_INFO`.  Do not create iptables/nftables
rules or write packet captures merely to obtain byte counts.

## Cache regime: recorded, not a byte-result gate

The primary exact application-byte counts do not depend on page-cache state.
Cache dropping is therefore not a gate for the core H/G/C run.  Before every
trial the orchestrator must still confirm that no holder or gateway process
from the previous trial remains, record `MemAvailable` and dirty/writeback
pages on `H` and `G`, and retain the same declared procedure for every cell.

With the current identity pre-read, the honest regime label is buffered,
pre-read warm cache.  The campaign may report exact directional bytes under
that label and exclude duration from inference.  If descriptive cold-input
duration is later desired, both data holders support noninteractive sudo and
can run a symmetric `sync` plus page-cache drop on **both** `H` and `G` before
every trial after the one-pass repair.  Because cache dropping is host-wide,
that optional duration campaign requires a maintenance window; it does not
block the exact byte campaign.  Buffered trials must never be called “cold”
without the corresponding control.

The opaque NFS server cache is irrelevant to the H/G/C physical design because
`/mnt/netai` is excluded from core trials.

## Binary and orchestration feasibility

The standalone experiment uses only Rust's standard library.  All three roles
are x86-64 and report glibc 2.39.  A single GNU x86-64 release binary built
locally should therefore be portable after these checks:

1. record `file`, `ldd`, binary size, and SHA-256 locally;
2. copy only that binary to user-owned locations on `G` and `C` via the
   already working BatchMode SSH paths;
3. verify the remote binary SHA-256 before execution;
4. do not copy the dataset: the exact H/G copies already exist;
5. bind listeners to the declared data-plane addresses, not SSH/NAT
   addresses; and
6. remove neither binary nor results until all hashes and manifests have been
   collected.

No copy or remote execution was performed during this audit.  Deployment is a
pending preflight step within the authorized core experiment and does not
require Git.

## NFS and namespace exclusions

`/mnt/netai` is NFSv4.1/TCP at `10.255.255.4`.  It proves a routed remote
filesystem path, but pNFS is not configured and no physical backend node,
replica, or storage device is exposed.  A local ext4 copy versus this NFS path
would jointly change placement, filesystem, protocol, media, and client/server
cache.  Such a comparison is a pilot total-path effect only.

Network namespaces and veth pairs are likewise diagnostic.  They can isolate
logical counters, but they do not create physical nodes.  The H/G/C assignment
already provides the physical roles, so netns/veth must not appear in the core
claim.

## Conditional GO gates

The physical campaign may start only after all of these gates pass:

1. freeze whether the identity pre-read is retained; if retained, label the
   stream warm-cache and exclude duration from inference; preferably repair
   and test the one-pass input stream;
2. freeze expected dataset size, input digest, and result digest;
3. verify full H/G dataset hashes before the campaign and record the cache
   regime used for every block;
4. record and match the H/G/C physical identity evidence before and after;
5. verify that the selected H and G listener ports are unused and mutually
   reachable without changing the declared route;
6. freeze the release-binary hash and verify the same bytes on every role;
7. verify exact application byte/hash conservation on a short physical pilot;
8. measure idle NIC noise and set a rejection threshold before viewing
   treatment results;
9. time one complete four-cell block only for scheduling, then freeze a
   feasible repeated-integrity block count and stopping rule;
10. keep duration descriptive and make no latency or physical-device
   treatment inference;
11. reject any trial with identity drift, dataset metadata drift, digest
   mismatch, extra/missing bytes, process leakage, bond change, link-failure
   delta, route change, retransmission anomaly beyond the frozen rule, or
   background-traffic violation; and
12. retain the NFS and all loopback/netns results as diagnostics, never as
   substitutes for H/G/C physical evidence.

With these gates satisfied, the host inventory supports a paper-grade physical
placement crossover.  Before they are satisfied, the correct status is
**conditional GO, no physical results yet**.
