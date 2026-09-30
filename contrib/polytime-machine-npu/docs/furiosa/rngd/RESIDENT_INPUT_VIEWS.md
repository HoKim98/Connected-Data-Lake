# Resident input views

`runtime/resident.rs` retains exact layout selection for output allocations
and mutable inputs. A HostUpdated input borrows a current produced allocation when its
identity and generation match and its requested Copy coordinates fit.

For each requested `(host,device,length)` span, intersect its host extent
with the supplied CPU prefix. Cover every resulting byte with resident spans
whose host-to-device displacement matches. Require sufficient device size,
the same chip count, and shared storage whenever the request needs peers.
The backing buffer supplies the size bound; the layout supplies Copy offsets.
A gap or a displacement change selects the ordinary upload path.

Parameter inputs keep exact layout selection. The borrowed view retains the
producer allocation's metadata. Its physical
padding is cleared through the existing prefix rules. The CPU-visible bytes
and output downloads retain their ordinary path. Host edits advance the
identity generation before any input view is selected.

GPT first and mid T4 Query outputs store four rows with 2048 bytes per row
per card. Attention A128/K127 consumes one row with the same 2048-byte card
partition. The first row maps to device offset zero in both EDF Copy nodes.
This pair therefore shares its resident input address. Attention output uses
the same column partition. T4 weighted-V input extends it to four rows.

Output placement considers larger buffers already held by the same identity.
A compatible buffer with sufficient capacity and available input ownership
becomes the exact output layout's backing storage. After the output advances
its generation, the next larger input borrows this buffer and clears padding.
A larger private input inherits shared storage from its current compatible
producer. This permits later shared outputs to reuse the enlarged backing.
Each allocation retains its own layout and generation. Occupied input addresses
remain reserved until their PE invocation completes.

Read the first/mid T4 output Copy and A128/K127 input Copy with the decoder
in `examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py`.
The artifacts live in `/mnt/build/polytime-goal2-gpt/target-contracts-legacy`.
