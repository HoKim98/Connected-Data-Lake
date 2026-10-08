# Tensor foundation

```sh
just example tensor
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


`wasm_direct_core::math` provides allocation-free tensor operations over
caller-owned storage. Numeric code uses `core`; filesystem access, timing
and runtime entrypoints belong to the examples.

## Types

```rust
use wasm_direct_core::math::{
    shape::{Matrix, Runtime, Static},
    tensor::Tensor,
};

type Shape = Matrix<Static<2>, Runtime>;
let input = Tensor::<2, _, _, Shape>::new([1u32; 6], &[2, 3]).unwrap();
assert_eq!(input.get(&[1, 2]), Some(&1));
```

`Tensor<R, T, B, S>` separates rank capacity, element type, storage and shape.
Storage implements `AsRef<[T]>`, plus `AsMut<[T]>` for writes.

| Type | Constraint |
| --- | --- |
| `Static<N>` | Compile-time axis extent |
| `Runtime` | Runtime axis extent, represented by `None` in the type descriptor |
| `Dynamic<R>` | Fixed rank with runtime extents |
| `Bounded` | Runtime rank up to the tensor's const rank capacity |
| `Axis<D, Tail>` | Recursive list of independently constrained axes |
| `Matrix<M, N>` | Two axes |
| `Hypercube<D>` | Equal extents on every axis |
| `Cube<N, T, B>` | Rank three with a static edge |
| `Tile<R, N, T, S>` | Owned array of `N` elements |

Use `Option<T>` for missing elements. `element::Value` provides runtime
numeric variants; mixed variants and overflowing integer arithmetic fail.
Zero extents are empty dimensions; rank zero contains one scalar.
Constructors check storage length, shape, cardinality and stride overflow.

## Operations and specialization

- `map_into` and `zip_into`: caller-defined fused arithmetic; zip supports
  right-aligned singleton-axis broadcasting.
- `permute` and `reshape`: borrowed views; reshape requires contiguous data.
- `fold`, `dot` and `reduce_into`: reductions with explicit initial values.
- `Matmul<TILE>`: const-sized accumulator tiles with partial-edge handling.
  `typed` enforces compatible matrix axes at compile time.
- `Contract<K>`: arbitrary paired-axis contraction; zero contracted axes
  produce an outer product.

Input, accumulation and output types are independent. Operations preserve
their documented reduction order. Constants live in `math/consts.rs`.

Nightly specialization selects linear indexing for storage types that can
only acquire contiguous layouts through checked constructors. Permuted views
and custom buffers use stride-based indexing. The specialization is private.

## Benchmarks and tests

Run commands from the repository root:

```sh
cargo test -p wasm-direct-example-tensor --no-default-features --offline
cargo build -p wasm-direct-example-tensor --bin wasm-direct-example-tensor --profile nostd \
  --features example-runtime --target x86_64-unknown-linux-gnu \
  -Zbuild-std=core,alloc --offline
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor
```

The benchmark covers fused arithmetic, dot product, tiled matrix
multiplication, cube reduction and permuted hypercube reduction. Setup is
outside the timed region, inputs are supplied at runtime, and results are
checked. The host also runs SwiGLU and cached-attention fixtures.

`foreign-lang-items` assigns panic-handler ownership to the test harness.
The standalone host uses the core Linux allocator and blocking eDMA.
`-Zbuild-std=core,alloc` rebuilds those crates with the profile's panic
behavior; it does not enable `std`. Logging requires `tracing`;
detailed logging requires `tracing-debug`.

## PolyASM execution

Set `POLYASM_TOOLCHAIN` to a Rust toolchain with the PolyASM target and
Cranelift backend, and `GUEST_DIR` to a Cargo output directory.

```sh
rustup run "$POLYASM_TOOLCHAIN" cargo rustc -p wasm-direct-example-tensor-guest --lib \
  --crate-type cdylib --profile nostd --target polyasm64-unknown-unknown \
  --config 'build.rustflags=["-Zcodegen-backend=cranelift"]' \
  --target-dir "$GUEST_DIR" --offline
cargo build -p wasm-direct-example-tensor --bin wasm-direct-example-tensor --profile nostd \
  --features example-polytime --target x86_64-unknown-linux-gnu \
  -Zbuild-std=core,alloc --offline
```

The guest depends on `wasm-direct-core` and publishes each kernel as an
`#[export]` work: `tensor-matmul`, `tensor-fused`, `tensor-dot`,
`tensor-cube` and `tensor-hypercube`. Its compiler-selected `polyasm_entry`
runs the combined kernel check.

Use `polyasm32-unknown-unknown` when the backend requires 32-bit addresses.
Set `GUEST` to the emitted image
(`$GUEST_DIR/polyasm64-unknown-unknown/nostd/wasm_direct_example_tensor_guest.poly`), `MEMORY`
to the desired initial-memory output, and `INSPECT` to the desired
inspection output:

```sh
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor \
  polytime "$GUEST" 10 "$MEMORY"
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor \
  polytime-inspect "$GUEST" "$INSPECT"
```

The runner instantiates each kernel work through the work ABI `#[export]`
publishes, checks it with both benchmark seeds and returns measurements.
These timings describe the selected interpreter and include the work
lifecycle calls.
The memory snapshot contains linked data and working space before execution.

Read the `polyasm_entry` record number from the inspection output and assign
it to `RECORD`. This entry checks all five kernels with both seeds and
returns `BENCH_VERIFIED` (42) only when every comparison succeeds:

```sh
target/debug/wasm-direct run --machine rv64 --machine-record "$RECORD" \
  --machine-expect-exit 42 "$GUEST"
```

Record numbers and memory images belong to a particular compilation.
Never reuse either with a different guest image.

## RTL simulation

Set `CIRCUIT`, `TESTBENCH`, `MEMORY_HEX` and `SIMULATION` to output
paths, and use a 32-bit guest with its matching `MEMORY` and `RECORD`.

```sh
target/debug/wasm-direct build --machine verilog \
  --machine-memory "$MEMORY" --machine-record "$RECORD" \
  --machine-output "$CIRCUIT" "$GUEST"
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor rtl-prepare \
  "$MEMORY" "$TESTBENCH" "$MEMORY_HEX" "$RECORD" 0 42
iverilog -g2012 -s bench -o "$SIMULATION" "$CIRCUIT" "$TESTBENCH"
vvp "$SIMULATION"
```

The generated testbench checks the result, rejects host calls and enforces
`BENCH_RTL_CYCLES`. Icarus is optional validation tooling. Simulation does
not establish execution on a physical FPGA.

## Architecture coverage and current runtime limits

The tensor API has no architecture-specific intrinsics or allocator
requirements. Backend admission still depends on operations and working-set
bounds; a tensor type alone does not establish an `Always` proof.

| Target | Execution considerations |
| --- | --- |
| Rust / x86_64 / AArch64 / RISC-V | Native code or the selected Polytime CPU backend; emulation timings are not hardware timings |
| Wasm | Requires a compatible runtime and any builtins used by the caller |
| eBPF / XDP | Bounded integer kernels; userspace BPF execution does not establish kernel verifier acceptance |
| Verilog / FPGA | Board-specific admission and clock model; the memory port uses 32-bit addresses |
| CUDA / PTX | CUDA driver and matching emitted PTX; see [GPU validation](GPU.md) |
| DPA / DPU / P4 | Device-specific admission and execution; full tensor integration is incomplete |

End-to-end coverage across every target, automatic heterogeneous placement,
physical FPGA execution and parallel GPU throughput remain incomplete.

## Neural networks and checkpoints

`math` contains encoded linear projection, embeddings, RMSNorm, split-half
RoPE, grouped-query attention, KV caches, SwiGLU, residual decoder blocks and
greedy token generation. Geometry and scratch capacities use const parameters;
weights and caches can use caller-owned storage.

`math::learning` provides softmax cross entropy, linear-layer gradients, SGD
and classification-head training. SwiGLU supports backward propagation.
Full attention and decoder backpropagation are not implemented.

`decoder::Math` selects transcendental operations for the target.
`elementary::Portable` implements these operations using core arithmetic;
the host example uses this policy.

- [Checkpoint import and formats](../../contrib/dynmodel/README.md)
- [Qwen3 token inference and encoding](QWEN3.md)
- [Inference service](../../services/ai-inference/README.md)

## Architecture references

Storage, compute tiles, mixed static/runtime shapes and accumulator types
follow concepts described in [cuTile Rust: Tensors and Tiles](https://nvlabs.github.io/cutile-rs/main/guide/tensors-and-tiles.html).
The separation of arithmetic and backend execution also draws on
[furiosa-opt's virtual ISA library](https://github.com/furiosa-ai/furiosa-opt/blob/main/furiosa-opt-std/src/lib.rs).
Neither project is a dependency.
