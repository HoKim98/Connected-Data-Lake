# CXL transport experiments — analysis

There is no data to interpret. [`RESULTS.md`](RESULTS.md) is empty of
measurements because no run of this suite is recorded in this directory.

This file states what the suite would and would not establish.

## What a completed run would establish

**A quantified alternative, not just an assertion.** The value of a
memory-semantic shared region is usually argued by pointing at what it avoids.
The `baseline` arm makes the alternative concrete by measuring it: single- and
multi-stream TCP, and one-sided RDMA write and read, on the same pair of hosts
that the other arms use.

**Wire-format portability, stated honestly.** The `xnode` arms ship a
*completed* region to a separate physical host and have the real consumer
reconstruct and checksum-verify it. A `rc=0` with byte-identical checksum
establishes that the region's bytes are node-portable. The harness's own
documentation is explicit that this is **not** a cross-node zero-copy result —
the wire copy is real, and the live producer/consumer handoff is intra-node
only. That distinction is the whole point of running the arm separately.

**The cost of emulating memory semantics over a message fabric.** The `emu`
arms materialize the shared region by per-4 KiB-page fetches, one wire fetch
per page, over TCP or one-sided RDMA read. This gives a per-access cost that
can be set against a coherent load. It is the closest thing to a controlled
answer to "why not just do this over the network", and it is measured rather
than argued.

**A unit-honest comparison, if the caveat is carried.** The emulation moves a
4 KiB page per round trip while a coherent load moves a 64-byte cache line.
Per *access* the emulation is far worse; per *byte* it is much closer. Any
citation of the emulation numbers that drops this caveat converts a latency
result into a bandwidth claim it does not support.

## What a completed run would *not* establish

**Cross-node zero copy.** It is not achievable over Ethernet or RDMA at all: a
message fabric copies the payload on every access. No arm of this suite claims
otherwise, and the `xnode` arm exists partly to make the boundary explicit.

**Anything portable between clusters.** Bandwidth and per-page latency are
properties of the NIC, the fabric, the GID index, the switch path and the two
hosts. A figure from one cluster is not a figure for another.

**Anything at all if `perftest` versions differ.** The tool's out-of-band
handshake breaks silently across versions. The harness works around this by
running the peer's older `ib_*_bw` on both ends and records what it did in
`dist/perftest_provenance.log`. A number without that log is not
interpretable, because the failure mode is a plausible-looking wrong result
rather than an error.

**Anything about the single-node arms if the native tools were skipped.** The
`build` step prints `rdma_xfer SKIP` or `cxl_emu SKIP` when `libibverbs-dev` is
absent, and continues. A build transcript must be checked, not assumed.

## Why no run is recorded here

The single-node half could in principle run anywhere. The two-node half —
which is where the comparative value lies — needs a second physical host
reachable by passwordless `ssh` over RoCE, with `libibverbs` and
version-matched `perftest` on both ends, same ABI, and a fabric configured so
that `hop_limit` 64 works in both directions. This checkout has no access to
such a pair, and the harness correctly refuses to run those arms against
placeholder configuration rather than emitting a degraded number.

Recording only the single-node half would be misleading in a directory whose
comparative claims all live in the two-node half, so nothing is recorded.

## The honest current position

The harness exists and its entry point is one script with a documented command
list. No measurement from it exists here. Nothing in this directory should be
cited as evidence about transport bandwidth, per-page emulation cost, or
region portability until `data/raw/` contains a completed run's
`$EXP_RESULTS` tree, including the `perftest` provenance log.
