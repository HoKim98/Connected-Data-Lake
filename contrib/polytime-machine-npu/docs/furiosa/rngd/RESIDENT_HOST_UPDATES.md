# Resident tensors and ordinary host writes

`ResidentProgram` owns device allocations by guest address and Copy layout.
Each address has a generation and the last host-visible byte sequence.
Host-updated and mutable inputs compare their current bytes with that sequence.
A change advances the generation and uploads the input into the selected layout.
Device outputs advance their generation and save their returned bytes.

Mutable downloads save the returned bytes under the input address recorded
by the completed stage. A later CPU write, including a copied prompt cache,
therefore participates in the same generation transition.
An unchanged tensor retains its current allocation and contents.
Shape changes still select the matching device Copy layout.

GPT deployment marks these input ordinals `host_updated:true`:

| Ordinary entry | Ordinals | Values |
|---|---|---|
| first tokenwise |1,9,10|token IDs, positions, scatter indices|
| mid tokenwise |0,1,23,24|attention output, residual, positions, scatter indices|
| last tokenwise |0,1|attention output, residual|
| attention |0,1,4|queries, gather indices, mask|

KV inputs retain their `mutable:true` declaration on writing stages.
Read stages follow the generation established by their preceding writer.
Immutable model tensors retain read-only residency.

Implementation: `contrib/polytime-machine-npu/src/runtime/resident.rs`,
`invoke` and `download_mutables`. The stage stores `active_inputs` alongside
`active_blocks` so the download connects each public port to its guest address.
`crates/wasm-direct-dylib-polytime/src/offload.rs::ports` reads the declarations.
The GPT deployment file is
`/mnt/build/polytime-goal3-gpt/layout-source-contract.json`.
