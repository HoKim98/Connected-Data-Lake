# LLVM AOT resident call sites

`wasm-direct gateway --polytime-mode aot --polytime-emitter llvm` selects
LLVM host code generation for an admitted NPU deployment.
The ordinary PolyASM container, FXB preparation, resident tensors and
authored driver retain the same serving lifecycle.

The prepared module supplies caller record, call PC, callee record,
resident entry address and its retained context for each admitted site.
The LLVM module requires that caller/PC/callee triple in the decoded source.
Other calls keep their ordinary source bodies.
At the admitted site it stores guest x0 into a host register array and calls
`entry(file, linear_memory, context)` using the platform C ABI.
The returned status follows the existing AOT status contract.
The result in file[0] returns to guest x0 after the resident call completes.

Resident calls expose pointers into guest linear memory.
Frame analysis marks the admitted caller's local and incoming frame pointers
as exposed, including pointers stored in its argument array. The existing
interprocedural rules propagate that exposure to callers. These frames stay
in guest memory; eligible CPU-only frames retain native allocation.
LLVM optimizes register flow, arithmetic and loops with its O3 pipeline.
Full-library caching applies to ordinary modules. Resident modules carry
process-owned entry/context addresses and receive a fresh linked library.
Compiled LLVM parts retain their existing text-dependent reuse rules.

Core locations: contrib/polytime-llvm-aot/src/{lib,module,lower}.rs and
crates/wasm-direct-dylib-polytime/src/lane.rs.
Build the host executable with:

```sh
CARGO_TARGET_DIR=/mnt/build/connected-data-lake/target cargo build -p wasm-direct --release --no-default-features --features npu,bench-http,tracing,wasm-direct-dylib-polytime/llvm
```

Use `POLYTIME_LLVM_AOT_CACHE=/tmp/root-qwen-llvm-cache` in the serving VM.
`POLYTIME_LLVM_AOT_GUEST_FRAMES=1` retains every frame in guest memory.
The same-VM client uses16 generated tokens, one warmup and three timed calls.
Qwen completes its performance condition before the GPT deployment begins.
