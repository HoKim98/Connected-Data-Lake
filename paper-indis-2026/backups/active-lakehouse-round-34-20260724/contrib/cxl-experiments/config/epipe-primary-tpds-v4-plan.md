# Prospective campaign plan — ePipe over CXL (TPDS v4 evidence)

Fixed before any confirmatory v4 launch. Amendments require a new numbered plan
file; superseded launches are retained immutable and excluded from inference.

## Estimand and decision rules

- Contract: `epipe-primary-tpds-v4.conf` (embedded in the campaign executable;
  disk/embedded equality enforced at launch).
- Four confirmatory campaigns, sequential, on an otherwise idle host:

  | Campaign | Placement | Producer CPU | Consumer CPU | Schedule seed | Input seed |
  |---|---|---|---|---|---|
  | A0 | adjacent (same socket) | 10 | 11 | 9127 | 11400714819323198485 |
  | A1 | adjacent (same socket) | 10 | 11 | 9073613512604113425 | 460495345468891366 |
  | F0 | fabric (cross socket) | 10 | 22 | 9127 | 11400714819323198485 |
  | F1 | fabric (cross socket) | 10 | 22 | 9073613512604113425 | 460495345468891366 |

- Geometry: 1 GiB stream, 16 MiB shared extent, 64 KiB chunks, 16 credits,
  16-slot ring, 12 blocks x (1 warmup + 5 repetitions), folds fnv + crc32c,
  arms guest/host/window/pipe/tcp, criterion transport-confirmatory.
- Shared extent and work files reside on a tmpfs mount (`/dev/shm`); the extent
  is the only object shared between the producer domain and the consumer
  domain during a launch.
- Primary decision (each campaign, each assigned cell fold x {pipe, tcp}):
  every retained block ratio guest/control must exceed 1. Guest/host and
  guest/window are descriptive (activation and staging decomposition).
- Placement claim: the primary decision must hold at BOTH placements. The
  adjacent/fabric contrast is reported descriptively per cell.
- Supporting inference: under the randomization null that the seeded
  within-block arm rotation is exchangeable, a sign-complete cell (12/12)
  has exact two-sided probability 2^-11. No population inference is made.
- Outlier policy: a campaign invalidated by an external interference event
  (recorded in its logs or environment records) is rerun in full under a new
  output name; the invalidated directory is retained and excluded. Blocks are
  never selectively dropped.

## Companion evidence (rerun under this plan)

- `epipe-auxiliary-tpds-v13` contract rerun (phases profile/futex/size/geometry)
  for the memory falsifier, blocking-transition census, stream-size endpoints,
  and the 3x3 chunk-credit grid.
- `epipe-capability-campaign` rerun for the interface/mapping/dataflow censuses
  and the post-decoding denial matrix.
- `epipe-state-model` exhaustive run for the four bounded per-slot models.

## Environment fixed for all runs

- Governor `performance` on all logical CPUs; producer/consumer pinned per the
  placement table; tmpfs work directory; production cargo profile; dynstat
  `CLOCK_MONOTONIC_RAW` integer-nanosecond timing; toolchain identities pinned
  by the v4 contract rows.

## Exclusions declared in advance

- All `*-dry-*` outputs are development evidence, never inference inputs.
- All pre-v4 archives under `target/experiments/` are development evidence for
  this paper (they realized earlier contracts).
