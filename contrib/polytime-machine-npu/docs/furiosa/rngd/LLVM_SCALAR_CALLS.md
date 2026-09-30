# Scalar calls in the LLVM host emitter

The LLVM frontend flattens argument fields in declaration order.
Each field consumes one common slot and chooses the integer or float bank.
For `(pointer, u64, f32, pointer)`, the locations are x0,x1,f2,x3.
`polytime-frontend-llvm/src/lib.rs::flatten` splits wide values into I64 halves.
`lower.rs::place_registers` writes each field to its numbered slot.
`polytime-llvm-aot/src/image.rs::declared_mask` uses the same sequence.

Flow analysis retains defined floating values across calls.
Its backward pass follows each callee's written registers and requested
answers, so a caller receives changed values while its other values persist.
`flow.rs::settle` clears the integer argument window and adds declared answers.
The shared float state follows the ordinary emitted instruction stream.

Qwen's `write_probability` receives the probability in f2 and keeps it in f28
while tokenizer and string routines run. Its emitted signature carries p34,
the bit number for f2. `bf16_with_maximum` receives its maximum in f5/p37.
The tokenizer closure pointer travels in x3/p3.

Create the ordinary native product and retain its generated LLVM text:

```sh
POLYTIME_LLVM_AOT_CACHE=/mnt/build/polytime-goal3-qwen/root-llvm-cache POLYTIME_LLVM_AOT_KEEP_IR=/mnt/build/polytime-goal3-qwen/root-qwen-float-flow.ll /mnt/build/connected-data-lake/target/release/wasm-direct build --polytime-emitter llvm --emit so --artifact-dir /mnt/build/polytime-goal3-qwen/root-llvm-build /mnt/build/polytime-goal3-qwen/qwen-http.poly
```

The resident gateway uses these same call rules when emitting CPU functions.
Its admitted model calls retain the compiled EDF deployment on the NPU.
