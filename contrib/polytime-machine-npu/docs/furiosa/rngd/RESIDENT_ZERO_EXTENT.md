# Resident zero-padded extents

`runtime/resident.rs` treats a `zero_padded_prefix` as a complete tensor:
the supplied host bytes form its prefix and every remaining byte is zero.
Two host prefixes describe the same tensor when their common bytes match
and the extra bytes in either prefix are all zero.

The resident generation advances when those complete tensor values change.
A prefix that grows through zero bytes retains its device generation.
The host mirror still adopts the new prefix length. A later mutable download
updates that mirror with the bytes written by the PE.

Each allocation also retains its last zero-padded host extent. A later upload
keeps the established zero tail. If the host extent shrinks, Copy pairs map
only the excluded logical bytes to device ranges for clearing. A first upload
clears the allocation; an output-produced allocation resets this tail metadata
and retains the existing complement-clearing path.

For Qwen, cache inputs4/6 use a33,580,032-byte contiguous device allocation.
Each decode adds one host-visible row. The extra zero row already resides
in the initialized device allocation; retaining its generation preserves
the preceding K/V rows and the initialized tail.

Mutable clear operations use a zero buffer covering their whole allocation.
Cold read-only weight padding uses bounded4-MiB chunks. Both forms execute
before the associated host upload. This keeps the initial padded values
and subsequent cache values under the same tensor semantics.

Build `wasm-direct` with `npu,bench-http,tracing`, place the release executable
in `/mnt/build/polytime-goal3-qwen/`, and start its existing gateway deployment
inside the64-vCPU104-GiB VM. Run the single client in
`experiments/rngd-gateway-20260929T090842` from the NPU host after warmup.
`POLYTIME_RESIDENT_TIMING=1` reports input, PE, output and mutable transfer time.
