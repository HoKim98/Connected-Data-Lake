# Tensor kernels and Qwen3 layers

```sh
just example tensor
```

The default command, `bench`, measures the five tensor kernels, a residual
SwiGLU classifier and cached grouped-query attention natively and writes one
JSON line per measurement. `--help` lists every command; `--output FILE`
sends a command's result to `FILE`, `/dev/stdout` by default.

The example has two crates:

| Crate                                        | Role                                                                                                                                                         |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`wasm-direct-example-tensor-guest`](guest/) | The kernels, the checkpoint projection and the portable transcendentals, as one `no_std` library and one PolyASM image                                       |
| [`wasm-direct-example-tensor`](runner/)      | The runner: native measurements, checkpoint import, Qwen3 layer and tokenizer commands, and the guest image on Polytime, a GPU machine and an RTL simulation |

## Tensor types

`wasm_direct_core::math` holds allocation-free tensor operations over
caller-owned storage.

```rust
use wasm_direct_core::math::{
    shape::{Matrix, Runtime, Static},
    tensor::Tensor,
};

type Shape = Matrix<Static<2>, Runtime>;
let input = Tensor::<2, _, _, Shape>::new([1u32; 6], &[2, 3]);
```

`Tensor<R, T, B, S>` separates rank capacity, element type, storage and
shape. Storage implements `AsRef<[T]>`, and `AsMut<[T]>` for writes.

| Type               | Axis rule                                        |
| ------------------ | ------------------------------------------------ |
| `Static<N>`        | Compile-time extent                              |
| `Runtime`          | Runtime extent                                   |
| `Dynamic<R>`       | Fixed rank, runtime extents                      |
| `Bounded`          | Runtime rank up to the rank capacity             |
| `Axis<D, Tail>`    | Recursive list of independently constrained axes |
| `Matrix<M, N>`     | Two axes                                         |
| `Hypercube<D>`     | Equal extents on every axis                      |
| `Cube<N, T, B>`    | Rank three with a static edge                    |
| `Tile<R, N, T, S>` | Owned array of `N` elements                      |

`map_into` and `zip_into` apply caller-defined fused arithmetic, `zip_into`
with right-aligned singleton broadcasting. `permute` and `reshape` answer
borrowed views. `fold`, `dot` and `reduce_into` reduce with explicit initial
values. `Matmul<TILE>` multiplies through const-sized accumulator tiles and
handles partial edges; `typed` fixes compatible matrix axes at compile time.
Input, accumulation and output types are independent, and every operation
keeps its documented reduction order.

`math` also holds encoded linear projection, embeddings, RMSNorm, split-half
RoPE, grouped-query attention with KV caches, SwiGLU, residual decoder
blocks, greedy sampling, and `math::learning` with softmax cross entropy,
linear-layer gradients and SGD. `decoder::Math` selects the transcendentals
of a target; `elementary::Portable` computes them with core arithmetic, and
the guest's `elementary` module publishes that policy.

## Native measurements

```sh
just example tensor bench --iterations 1000
```

| Measurement                | Workload                                                             |
| -------------------------- | -------------------------------------------------------------------- |
| `fused`                    | `left * scale + right` over an 8x8 matrix                            |
| `dot`                      | Dot product of two 8x8 matrices                                      |
| `matmul`                   | Tiled 8x8 matrix product                                             |
| `cube-reduce`              | Sum of an 8x8x8 cube                                                 |
| `hypercube-permute-reduce` | Sum of a reversed-axis 8x8x8x8 hypercube                             |
| `swiglu`                   | Residual SwiGLU block and classification head over generated weights |
| `cached-attention`         | One grouped-query decode step over 32 cached tokens                  |

Each line carries `iterations` and `elapsed_nanoseconds`; a kernel line
carries the `value` of its seeded workload, the SwiGLU line its `logits` and
`class`, the attention line the `sum` of its output. Inputs reach the timed
region through `black_box`, and setup stands outside it.

## Checkpoint import

```sh
just example tensor import "$CHECKPOINT" "$FEATURES"
```

`import` reads `gate.weight`, `up.weight`, `down.weight` and `head.weight`
in output-major shapes `[32,16]`, `[32,16]`, `[16,32]` and `[4,16]` from a
`.safetensors` file, a GGUF file (by its magic bytes) or an `.onnx` graph.
`FEATURES` holds 16 whitespace-separated floats. External ONNX data takes
`--external LOCATION=PATH`, one flag per file. Weights stay encoded; the
classifier decodes them block by block. The result line carries the logits,
the class and the timing.

[`dynmodel`](../../contrib/dynmodel/README.md) describes the formats.

## Qwen3-0.6B

The model commands read `--model-dir`, which defaults to
`AI_INFERENCE_MODEL_DIR` and to `./data/ai-inference/Qwen3-0.6B`. The
`just _ai-inference-model` recipe fills that directory with the weights,
vocabulary, merges and Unicode category data.

| Command                 | Result                                                  |
| ----------------------- | ------------------------------------------------------- |
| `layer --index I`       | The 1024 output floats of one pretrained decoder layer  |
| `decode TOKEN...`       | Raw token bytes, incomplete UTF-8 included              |
| `encode PIECE...`       | Token ids of caller-split pieces as little-endian u64   |
| `encode --text TEXT...` | Token ids of ordinary text after Qwen3 pre-tokenization |

```sh
just example tensor --output layer.f32 layer --index 0
just example tensor decode 358 2776
just example tensor --output ids.u64 encode --text 'Hello, world!'
```

`layer` binds one decoder layer through `dynmodel::qwen3::layer` and runs
one step of it over a generated input and a one-position KV cache. Served
chat inference lives in one `services/ai-inference/<model>` crate per model
on the model crate `models/ai-inference`
([AI inference service](../../services/ai-inference/README.md)).

Encoding indexes the vocabulary and the merge table for binary search over
caller-owned slots. `pretoken::Pieces` applies the Qwen3 split rules with
`unicode::Categories` classifying characters from the supplied Unicode
data, and `bpe::merge` merges inside each piece. Special-token spellings in
ordinary text stay ordinary text.

## The PolyASM guest

```sh
just example tensor guest --toolchain polyasm-stage1-llvm
```

`guest` compiles the guest library with the named PolyASM toolchain
(`POLYASM_TOOLCHAIN` sets the default) for `polyasm64-unknown-unknown` and
writes `target/tensor-guest/wasm_direct_example_tensor_guest.poly`.
`--target polyasm32-unknown-unknown` selects 32-bit addresses, and
`--backend cranelift` the Cranelift code generator. The toolchain's `rustc`
matches the workspace `rust-version` and the language features
`wasm-direct-core` uses.

The image publishes these works through `#[export]`:

| Work                | Arguments                                   | Answer                                                  |
| ------------------- | ------------------------------------------- | ------------------------------------------------------- |
| `tensor-matmul`     | seed                                        | Total of the tiled matrix product                       |
| `tensor-fused`      | seed                                        | Total of the fused arithmetic                           |
| `tensor-dot`        | seed                                        | Dot product                                             |
| `tensor-cube`       | seed                                        | Cube reduction                                          |
| `tensor-hypercube`  | seed                                        | Permuted hypercube reduction                            |
| `tensor-elementary` | f32 bits                                    | Bits of `exp + pow + sin + cos + sqrt` at that argument |
| `tensor-project`    | checkpoint, length, input, output addresses | Count of projected floats                               |

Its compiler-selected `polyasm_entry` answers `kernels::combined()`, the
sum of all five kernel workloads over both benchmark seeds, so a CPU
machine, an RTL simulation and a GPU launch each reach the whole workload
through one record.

### Polytime

```sh
just example tensor polytime --samples 10 --memory target/tensor-guest/memory.bin
just example tensor elementary --value 1
just example tensor project "$CHECKPOINT"
just example tensor inspect
```

`polytime` decodes the image as a `polytime::RuntimeWorkModule`,
instantiates each kernel work through the typed work ABI and calls it with
both seeds. Each line carries the work, its numeric id, the seed, the sample
count, the elapsed nanoseconds, the `polytime` answer and the `native`
answer of the same function from the linked library. The timing describes
the interpreter lane and includes the work lifecycle calls. `--memory`
writes the linked data image at its offsets inside a 1 MiB linear memory
whose upper half is the stack window.

`project` places the checkpoint, the input `1, 2, ..., 16` and the output
in guest memory through the guest's own allocator and calls
`tensor-project`; the checkpoint holds a `[4,16]` matrix named `weight` in
Safetensors or GGUF (F32, F16, BF16, Q4_0 or Q8_0). `inspect` writes the
entry record and every record with its name and decoded instructions. A
record number and a memory image belong to one compilation of the guest.

### GPU

```sh
just example tensor gpu
just example tensor gpu --launcher "$LAUNCHER" --device 0
```

`gpu` composes `polytime::Runtime<PolyasmFrontend, (), AheadOfTime, ()>`
and runs the image on a `polytime_machine_gpu::GpuMachine`, which lays every
record down as PTX and writes the launch entry. The stack pointer starts at
the aligned top of the linear memory. The command writes the PTX, the
memory image, the entry's launch ordinal and the native value of
`kernels::combined()`. `--architecture sm_MM`, `--frame-bytes`, and the
flattened `--polyasm-*` and `--aot-*` options shape the emission.

With `--launcher`, `polytime-machine-device` assembles the PTX with `ptxas`,
reads the device inventory through `nvidia-smi`, and runs the launcher with
`--device N --module CUBIN --entry polytime_entry -- MEMORY ORDINAL`. The
launcher's output follows the emission line.

### RTL simulation

```sh
target/debug/wasm-direct build --machine verilog \
  --machine-memory target/tensor-guest/memory.bin --machine-record "$RECORD" \
  --machine-output target/tensor-guest/circuit.v \
  target/tensor-guest/wasm_direct_example_tensor_guest.poly
just example tensor rtl target/tensor-guest/memory.bin "$RECORD"
iverilog -g2012 -s bench -o target/tensor-guest/simulation \
  target/tensor-guest/circuit.v target/tensor-guest/bench.v
vvp target/tensor-guest/simulation
```

`RECORD` is the `polyasm_entry` record `inspect` lists, from a
`--target polyasm32-unknown-unknown` image: the circuit's memory port takes
32-bit addresses. `rtl` writes `bench.v` and its `memory.hex`. The bench
serves the circuit's memory port from the image, runs the record within
`--cycles` clock cycles and prints `done`, `trapped`, `trap_kind`, the
`status` the record answers and the cycle count; the `rtl` line carries the
native value of the same workload.

### Toolchain bootstrap

A PolyASM toolchain with the Cranelift code generator builds from the
PolyASM Rust tree with this `bootstrap.toml`:

```toml
profile = "dist"
change-id = "ignore"

[build]
build-dir = "build"
target = [
    "polyasm-unknown-unknown",
    "polyasm32-unknown-unknown",
    "polyasm64-unknown-unknown",
    "x86_64-unknown-linux-gnu",
]

[rust]
codegen-backends = ["cranelift"]
lld = false
llvm-tools = false
llvm-bitcode-linker = false
```

## Architecture references

Storage, compute tiles, mixed static and runtime shapes and accumulator
types follow [cuTile Rust: Tensors and Tiles](https://nvlabs.github.io/cutile-rs/main/guide/tensors-and-tiles.html).
The separation of arithmetic and backend execution draws on
[furiosa-opt's virtual ISA library](https://github.com/furiosa-ai/furiosa-opt/blob/main/furiosa-opt-std/src/lib.rs).
Both projects stand outside the dependency graph.
