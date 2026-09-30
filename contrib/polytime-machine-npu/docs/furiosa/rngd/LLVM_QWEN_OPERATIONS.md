# Qwen host operations in LLVM AOT

Qwen's ordinary PolyASM product includes tokenizer vector operations,
reference-count atomics and the sampler's `Fexp32` instruction.
The LLVM emitter lowers these instructions in `polytime-llvm-aot/src/lower.rs`.

Little-endian atomics use LLVM sequentially consistent operations.
The address occupies register slot1; the operand occupies slot2.
Compare-and-swap reads its expected value from slot0 and writes the observed
value back to slot0. Stores read slot2. Widths are1,2,4,8 bytes.
The emitted address-alignment condition precedes each multi-byte access.

The128-bit vector bank lives in one thread-local32-entry array.
All compiled functions use that bank, retaining vector contents across calls.
Byte loads and stores follow the frame-placement map and accept alignment1.
Constants, scalar insertion/extraction, comparisons, bitwise operations,
byte masks, splats, shifts and rearrangement use LLVM vector instructions.
Vector stores remain visible to the register-flow analysis.

`Fexp32` preserves the existing emitter's binary64 range reduction.
It rounds `x*log2(e)` halfway away from zero, subtracts `n*ln(2)`, then
accumulates18 Taylor terms in their original divide/multiply/add order.
It multiplies by the binary64 exponent field for `2^n` and rounds to FP32.
The shared constants come from `wasm-direct-core/src/math/consts.rs`.
NaN, values above90 and values below-105 keep the existing branches' values.

Compile the ordinary CPU product directly before starting the NPU gateway:

```sh
/mnt/build/connected-data-lake/target/release/wasm-direct build --polytime-emitter llvm --emit so --artifact-dir /mnt/build/polytime-goal3-qwen/root-llvm-build /mnt/build/polytime-goal3-qwen/qwen-http.poly
```

The NPU gateway supplies the admitted resident call sites during its own
AOT compilation; its CPU arithmetic uses the same instruction lowering.

Scalar ABI values consume one common slot sequence and select x or f by type.
For `(pointer, u64, f32, pointer)`, the locations are x0,x1,f2,x3.
`image.rs::declared_mask` follows the frontend's `place_registers` sequence.
The sampler maximum at slot5 travels in f5. Wide values arrive as I64 halves.
These rules preserve probability values and tokenizer pointers across calls.
