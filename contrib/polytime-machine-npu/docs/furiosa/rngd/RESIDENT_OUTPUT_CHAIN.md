# Resident output and input continuity

`runtime/resident.rs::ResidentProgram` owns a host byte snapshot per tensor
identity and a device generation per layout. A `HostUpdated` input compares
its encoded bytes with the current snapshot. A changed span advances the
generation and uploads; equal bytes retain the current device generation.
Each completed output advances its identity's generation, stores its downloaded
host bytes, and assigns the generation to its active resident allocation.
The output's public bytes still reach guest memory before the source resumes.

EDF output padding may contain computed values beyond the source's active
prefix. Each completed output marks its allocation's padding as produced.
When the next zero-padded input reuses that allocation, the runtime derives
physical active ranges from `CopyFragment` source/destination pairs, clips
them to the supplied host length, sorts and merges the ranges, and clears
their physical complement across the complete allocation.
The clear uses the resident zero buffer and the PE COPY record list.
A changed input instead clears the complete allocation before its upload.
Both paths give the compiled input its required zero-padding semantics.

The key includes the source pointer identity; layout equality includes the
device block size and every canonical Copy fragment on every chip.
Output allocation selection also accounts for input buffers still in use.
Different layouts keep independent device allocations and generations.
Mutable cache ports retain their dedicated mutation/download schedule.

Build with `cargo build -p wasm-direct --release --no-default-features
--features npu,bench-http,tracing`. Set `POLYTIME_RESIDENT_TIMING=1` on the
gateway to collect phase times, task ticks, and transfer byte totals.
The shared HTTP benchmark is
`experiments/rngd-gateway-20260929T090842/reproduce.py`; execute its client on
the NPU host against the same VM port18126.
