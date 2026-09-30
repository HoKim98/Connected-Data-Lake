# Indexed mutable-row downloads

The call ABI's `mutable_indexed_rows` maps a writable input port to the I32
input port that selects its updated rows. It refines the already declared
`device_writable_inputs`. Every other mutable port keeps its complete download.
The source library supplies the write behavior paired with this declaration.

For GPT, `serving/src/model.rs:82` reads each scatter index and writes one
contiguous key row and one value row when the index is nonnegative.
Its ordinary function bodies and the licensed PE objects share this write set.
The call declarations are:

```json
{"gpt_first_tokenwise":{"mutable_indexed_rows":{"11":10,"12":10}},
 "gpt_mid_tokenwise_moe":{"mutable_indexed_rows":{"25":24,"26":24}}}
```

`crates/wasm-direct-dylib-polytime/src/offload.rs` reads original guest indices
after applying the source's operand conditions. It requires a writable leading
row layout and I32 index elements. Row −1 contributes an empty write set; every
other index must fit the actual leading dimension. The byte stride is the
product of the remaining actual dimensions times the element width.
The byte address is `leading_bytes + row * stride`.
The reserved leading region retains its host-side padding value. Sorted
overlapping and adjacent logical-row spans merge before submission.

`runtime/resident.rs::download_result_spans` intersects those host ranges with
each chip's existing Copy mapping. A clipped host start advances the matching
device start by the same byte offset. Outputs keep their existing copy plans.
The mutable scratch starts with the complete current guest prefix, so unchanged
rows survive the partial D2H copy. The returned full prefix still updates the
resident content record and guest tensor. All DMA workers join before return.

The one-token decode step selects its newly written logical KV row. Prefill
selects every scatter row present in the request. Device padding may overwrite
the reserved row; retaining host padding keeps that private activity outside
the logical-content comparison used to retain resident KV allocations.
This directly reduces the number of 64-span PLDA chains described in
[RESIDENT_DMA_BATCHES.md](RESIDENT_DMA_BATCHES.md).
