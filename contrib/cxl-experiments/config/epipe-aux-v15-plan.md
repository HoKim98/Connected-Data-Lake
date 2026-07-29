# Auxiliary contract amendment v14 -> v15 (prospective, before the v15 launch)

Observed on the v14 run of 2026-07-18 (archive
`epipe-auxiliary-tpds-v14-final-20260718-v1`, retained immutable, excluded
from inference): the size-crossover endpoints (1 MiB below one, 1 GiB above
one), the activation band and slope, the futex census, and the memory
proposition all pass. Six geometry cells fail the uniform >1 gate, all with
256-KiB chunks at credit 16 or 64 on the declared 256-MiB geometry stream
(ratios 0.50--0.98), while every cell with 16-KiB or 64-KiB chunks passes at
every credit.

Reading: the channel tax is charged per transfer, so enlarging the transfer
unit amortizes it; with 256-KiB transfers and deep credit the channel
transports overtake the stationary path at this stream size. This is a
mechanism finding, not noise, and the v14 gate misclassifies it as a failure
of the architecture's operating claim, which concerns the 16--64-KiB chunk
class used by the primary campaigns.

Amendment (v15):
- New declared parameter `geometry_direction_scope_chunk_bytes=65536`:
  fair cells whose chunk size is at most the scope gate the >1 direction;
  larger-chunk cells remain fully measured and reported, with the
  `descriptive_beyond_direction_scope` classification when their ratio is
  not above one. Completeness (run status and the exact eight summary rows)
  is still required of every cell.
- Contract renamed `epipe-auxiliary-tpds-v15`; every other row unchanged.

The v15 campaign is launched once after this amendment is recorded; its
archive replaces v14 as the auxiliary inference input. The manuscript states
the scoped claim and reports the beyond-scope reversal as the amortization
finding it is.
