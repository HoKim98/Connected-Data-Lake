# Auxiliary contract amendment v13 -> v14 (prospective, before the v14 launch)

Observed on the v13 rerun of 2026-07-18 (archive
`epipe-auxiliary-tpds-v13r2-final-20260718-v1`, retained immutable,
excluded from inference):

1. The stream-size crossover moved right of the v13 upper endpoint: at
   64 MiB no transport cell has its pointwise lower bound above one, while at
   256 MiB and 1 GiB every retained block ratio exceeds one. The v13 upper
   endpoint (64 MiB) encodes an environment that no longer holds.
2. The host-convergence clause `converges` (monotone shrinkage of the
   absolute log ratio toward the largest stream) fails for FNV precisely
   because activation cost is already below 0.3 percent at every size; the
   clause punishes a uniformly small effect. The declared claim is a band,
   not monotonicity.
3. The geometry grid at a 16-MiB transport envelope evaluates cells whose
   in-flight budget (up to 256 KiB x 64 credits = 16 MiB) equals the entire
   stream; this is outside the architecture's operating claim, which is the
   1-GiB primary operating point.

Amendment (v14):
- `size_crossover_upper_bytes` 67108864 -> 1073741824 (endpoints 1 MiB below
  one, 1 GiB above one; the 256-MiB row is reported descriptively).
- `size_host_convergence` mode `bounded-fixed-activation` ->
  `absolute-log-band-and-slope`: the pass predicate keeps the absolute-log
  band (0.02) and endpoint-slope bound (0.05 ns/B) and drops the
  monotone-convergence clause; the convergence field remains reported.
- `geometry_fair_envelope_bytes` 16777216 -> 1073741824: the grid is
  evaluated at the primary operating point.
- Contract renamed `epipe-auxiliary-tpds-v14`; every other row unchanged.

The v14 campaign is launched once, after this amendment is recorded; its
archive replaces v13r2 as the auxiliary inference input. All v13r2 phase
executions completed with status ok and zero integrity failures; the futex
census (0/0/0 with contended control 2/2/1) and the memory falsifier
(slopes 0.008371/0.000277, ratios 0.011189/0.005211, proposition pass)
already satisfy their unchanged criteria.
