# Prospective plan — uncredited diagnostic completion (A1, F0, F1)

Declared: 2026-07-18 ~17:10 UTC, before any of the three launches.

## Purpose

The existing uncredited diagnostic
(`epipe-primary-tpds-v4-uncredited-diag-adjacent-pair0-20260718-v3`,
INTEGRITY_ELIGIBLE) pairs with campaign A0 only. Round-004 review
(methodology seat, element 8) correctly notes that an A0-only diagnostic
cannot support a sixteen-cell universal about the credit discipline,
because the diagnostic's largest single-block credited-vs-uncredited gain
(+5.8 percent, pipe) exceeds A1's weakest printed block margin
(1.0568 → 5.68 percent). To close this with measurement rather than
scoping, the diagnostic is completed at the remaining three campaigns.

## Declarations (identical to the pair0 diagnostic except placement/seeds)

Contract: `epipe-primary-tpds-v4.conf` (unchanged, embedded-vs-disk
byte-exact enforced by the driver). Criterion: integrity-only
(INTEGRITY_ELIGIBLE expected; the diagnostic is confirmatory for nothing).
Channel credits: off. Stream 1 GiB, region 16 MiB, chunk 64 KiB,
credits 16, ring 16, pool-min 16, window slots 16, blocks 12,
repetitions 5, warmups 1, max-sign-flips 1048576, capability 23,
transport buffer request 1 MiB, tcp-bind 127.0.0.1, dynstat timing.

Sequential launches (shared core 10 forbids parallelism):

1. adjacent-pair1: cpus 10,11 (producer 10, consumer 11), schedule seed
   9073613512604113425, input seed 460495345468891366 →
   `target/experiments/epipe-primary-tpds-v4-uncredited-diag-adjacent-pair1-20260718-v1`
2. fabric-pair0 (cross-socket): cpus 10,22 (producer 10, consumer 22),
   schedule seed 9127, input seed 11400714819323198485 →
   `target/experiments/epipe-primary-tpds-v4-uncredited-diag-fabric-pair0-20260718-v1`
3. fabric-pair1 (cross-socket): cpus 10,22 (producer 10, consumer 22),
   schedule seed 9073613512604113425, input seed 460495345468891366 →
   `target/experiments/epipe-primary-tpds-v4-uncredited-diag-fabric-pair1-20260718-v1`

## Pre-declared analysis

For each diagnostic, from `epipe_primary_ratios.csv`:

- Per cell (fold × {pipe, tcp}) block ratios guest/uncredited-channel:
  count of retained blocks ≤ 1 (expected 0 under the architecture's
  claim; a nonzero count is reported as-is).
- Geometric-mean uncredited-vs-credited channel throughput change per
  cell, paired with the same-seed credited campaign
  (`epipe-primary-tpds-v4-final-*`), and the largest single-block change.
- No block exclusion; every scheduled block retained; failures reported.

The manuscript statement to be supported (or refuted) as measured:
"at every campaign, with the credit discipline removed, every retained
block ratio against the uncredited channels still exceeds one." The pair0
diagnostic already satisfies this (24/24 blocks > 1, minimum 1.0745).

Outliers: none may be excluded; OS-caused anomalies would require a
fresh prospectively declared re-run of the whole diagnostic (U15), not
block-level editing.

## Amendment 1 (2026-07-18 ~17:35 UTC, before relaunch)

The first adjacent-pair1 attempt
(`…-adjacent-pair1-20260718-v1`) ran to schedule completion but was refused
eligibility at sealing: concurrent manuscript-synchronization edits to
repository-root files (proposal, related-works notes) tripped the
source-ancestor identity watch. The refusal is integrity-mechanical and
independent of outcomes; the attempt is retained as development evidence
and excluded from inference. Relaunch declarations are byte-identical with
output identity `…-adjacent-pair1-20260718-v2`; fabric-pair0/fabric-pair1
keep their original `…-v1` identities (never launched). During the relaunch
window no repository-root or source-tree file may be written.
