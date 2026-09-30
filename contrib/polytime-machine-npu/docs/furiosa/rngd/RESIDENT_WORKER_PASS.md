# Resident stage worker pass

`resident.rs::execute_and_download` combines the input, PE, and output phases
inside one broadcast to the resident program's fixed per-chip worker pool.
The adapter `offload.rs::invoke_and_download` supplies public inputs, outputs,
mutable targets, and changed-row ranges through the same stage invocation.

The caller prepares allocations, argv arrays, input transfers, padding copies,
and assigned output transfers before entering the workers. Each worker owns
one chip's mutable session for the whole operation. The pool has exactly as
many workers as chip sessions; broadcast assigns one operation per worker.

Multi-card padding copies join the input-transfer list, including copies
for reused tensors. This makes peer-visible input bytes ready at the barrier.

1. Every worker completes its HBM padding copies and host uploads.
2. A barrier joins all chips before any model task begins.
3. Every worker runs its chip's complete PE-group task set.
4. A second barrier joins PE completion before downloads begin.
5. Workers download their disjoint host-byte intervals and return together.

Each input/task phase publishes errors before reaching its barrier. A shared
atomic error flag directs all chips through a common exit after that barrier.
Successful completion updates mutable generations, output generations, and
host contents with the same source identities as the separate-phase path.

CallScratch retains separate input and mutable-output arrays. Mutable outputs
start with the current input prefix, then receive the selected device ranges.
This gives DMA destinations exclusive host storage throughout the call while
retaining unchanged KV rows during indexed updates. The gateway copies these
completed arrays back into ordinary guest memory before returning.

Phase timing reports the maximum chip duration for each phase. Input timing
includes allocation/transfer-plan preparation; the total measures wall time
through the combined operation. Deployment results name the executable so
its scheduling boundary remains explicit. Build with both NPU and LLVM support:
```sh
cargo build --release -p wasm-direct --no-default-features \
 --features bench-http,dylib-polytime,npu,tracing,wasm-direct-dylib-polytime/llvm
```
