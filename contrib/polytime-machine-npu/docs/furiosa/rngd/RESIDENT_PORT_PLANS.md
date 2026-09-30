# Resident public port plans

`runtime/resident.rs::ResidentProgram::load` prepares every EDF public port.
A plan retains its private task binding, canonical tensor layout, standalone
allocation eligibility and per-chip physical padding flag.
Each stage owns one immutable input-plan vector and one output-plan vector.

Invocation retains those vectors through two `Arc` handles. Input placement,
output placement, generation updates and mutable downloads use the same plans.
The current guest identities, byte contents and device generations remain
per-invocation state. Thus the fixed EDF description is read once during
resident preparation while runtime tensor changes still drive transfers.

The padding flag comes from the destination Copy spans and allocation size.
Canonical output layouts reverse the Copy source/destination roles so that
matching producer and consumer layouts retain their existing equality rule.
Private task arguments continue to use each binding's block and offset.

Build the release gateway with `npu,bench-http,tracing` and instantiate the
same ordinary Qwen HTTP product. `POLYTIME_RESIDENT_TIMING=1` reports total
input time and its transfer component separately; their difference includes
host preparation. The shared client resides in
`experiments/rngd-gateway-20260929T090842/reproduce.py`.

The plan also expands every CopyFragment into `(host,device,length)` spans
once. Upload, download and padding-range construction reuse those spans.
This moves axis traversal, region joining and their allocations into warmup.
