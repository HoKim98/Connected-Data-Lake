# Active Lakehouse Campaign — Round 07

Round 07 closed at `2026-07-24T15:25:09Z` after `2059.56 s` of conservatively
continuous combined work, below both registered round thresholds.

The first freeze was discarded before any record because the normal client
could not open its registered packet-capture socket. After a capability repair
and a connection-free runtime readiness check, a new oracle and freeze passed
all pre-measurement gates. W001/R001 and W002/R002 were individually admitted.
W003 then failed the immutable packet-capture guard: the kernel snapshot
counted 50 packets and userspace processed 49, with zero reported drops. Timed
R003 did not start.

The pre-registration rejects the complete campaign after any such warm-up
failure. Consequently R001 and R002 have no manuscript value. The complete
remote evidence root, local freeze, and earlier pre-freeze attempt are retained
in distinct recoverable rejected-evidence directories. No value was analyzed,
removed, repaired, repeated, or bound.

The shutdown race was repaired under `contrib/` without relaxing the guard:
kernel statistics are snapshotted first and exactly the snapshotted FIFO
remainder is processed, while zero drops, processed-equals-captured, and zero
unclassified packets remain mandatory. Seventeen focused tests and an
independent code review accepted the repair.

Revision r08 was registered before work began. It reissues the complete
thirty-record schedule and uses new namespace
`indis26-lakehouse-q6-20260724-r08` and new PVC
`iceberg-q6-sf100-r08`. The new SF100 materialization was launched only on the
exact A100. Its progress and result were not read in Round 07 and are deferred
to the next charged round. Final PDF review count remains `0/8`; every
milestone and TODO remains open and unchecked.
