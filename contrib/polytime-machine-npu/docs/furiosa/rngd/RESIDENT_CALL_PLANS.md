# Reusing compiled call placement

Each module-owned `CallContext` retains up to256 argument plans.
A plan owns the chosen EDF ordinal, source word positions, actual and compiled
tensor dimensions, element widths, residency, and padding coordinates.
The key contains the call's scalar words and shape extents.
Ordinary input/output/scratch addresses are cleared from the key;
addresses used by shape or bucket expressions stay in the key.

The first encounter with a key runs scalar matching and bucket selection.
It chooses the candidate with the smallest total public tensor byte count.
Later calls reuse the immutable plan through `Arc`.
Guest addresses, source conditions, input elements, and memory spans are read
from the current invocation. The runtime then transfers changed bytes and
calls the already resident program.

The bounded map removes its first key when adding entry257.
Each callsite owns its map and the prepared module owns the callsite.
This keeps plan lifetime aligned with the compiled module and deployment.

Implementation:
`crates/wasm-direct-dylib-polytime/src/offload.rs`, `CallContext`,
`CallPlan`, `OffloadModule::new`, and `execute`.
`uses_word` retains every word referenced by a recursive dimension expression.
The same implementation handles Qwen, GPT, and other declared call layouts.
