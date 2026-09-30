# Resident DMA submission sizes

The authored channel supports one PLDA chain for 2..64 user spans whose
combined payload is at most 4 MiB. `node.rs::channel_scatter` selects it;
`transfer.rs::copy_user_batch` stages the spans in a coherent allocation,
writes one 32-byte descriptor per span, starts the chain and waits once.
The D2H path then copies the staged bytes to each caller destination.
Both files reside in `examples/furiosa-npu-driver-rngd/guest/src/kmod/`.

The deployed module `root-pending-in-place-furiosa_rngd.ko` carries this path.
Its `channel_scatter` instructions compare the count with 0x41 and the total
with 0x400001. Larger lists follow one transfer-and-wait per descriptor.

GPT KV tensors have many short row transfers per chip. The preceding
resident runtime combined those descriptors up to 1 GiB into one submission.
That submission crossed the count boundary and selected individual waits.

`contrib/polytime-machine-npu/src/runtime/resident.rs::submit_transfers` now
limits direct-channel requests to 64 spans and 4 MiB. A single larger span
keeps its ordinary direct-transfer path. The io_uring route retains its
1-GiB submission boundary. Span order and source/destination bytes stay intact.

Read the boundaries directly:

```sh
rg -n 'batch_candidate|copy_user_batch|total <= 4' examples/furiosa-npu-driver-rngd/guest/src/kmod/node.rs
rg -n 'copy_user_batch|USER_BOUNCE_CHUNK|wait_complete_n_spin' examples/furiosa-npu-driver-rngd/guest/src/kmod/transfer.rs
rg -n 'fn submit_transfers|let limit|let count = if direct' contrib/polytime-machine-npu/src/runtime/resident.rs
```

The candidate host build is recorded in
`/mnt/build/polytime-goal3-gpt/root-bounded-scatter-build.log`.
The GPT scalar-input deployment supplies the preceding output comparison.

`resident_port` also computes whether different chips write disjoint host spans.
`download_results` sends those chip lists through the existing worker pool.
Overlapping host spans keep their chip order. Every worker joins before the
host receives its result buffers. The candidate build for both changes is
`/mnt/build/polytime-goal3-gpt/root-parallel-download-build.log`.
