# Tensor kernels, SwiGLU and attention

```sh
just example tensor
```

The runner builds the guest library into a PolyASM container with the named
toolchain and code generator (or into a shared object for `--target host`).
For a container, it offers the machine crates `--available` names to a
`polytime::Runtime` that composes the PolyASM frontend, a proving plugin
chain (the loops walk of `polytime-plugin-loops`, then the bound guards of
`polytime-plugin-bounds` over the guest window), the JIT backend and the
`Requested` placement of `polylogy-graph`. The chain reads every record first,
so a machine that stands on the loops verdict (a kernel launch, an eBPF
program) takes the records the walk proved. Each machine crate answers what it
spells (`cuda` offers the GPU machine launched through the device runner once
per CUDA device the device crate finds), the placement asks the offers in the
`--available` order and settles every record on the first one that fits, and
the log carries one event per offer with the records it takes. The runner
names availability alone and the placement chooses the machine.

The records the placement puts on `npu` go to the RNGD card's machine of
`polytime-machine-npu`, composed into a second `polytime::Runtime` with the
ahead-of-time backend. A warm-up steps every work of the container once on
the facade's stepping lane, and the observer `polytime::warming` makes hands
each entry into one of those records (at most `--warm-entries` per record and
work) to the machine. The ahead-of-time compilation then lowers each record
whole into its device stage set under the wasm-direct-fs root `--npu-store`;
a record the machine leaves stays stepped, and the log tallies it under its
cause.

The runner then hands the artifact, the selected works and the criterion
settings to `wasm-direct bench`. The benchmarker opens the artifact on the lane
of its kind and times every selected work. The benchmarker's report goes to
`--output` (standard output by default) and its criterion records under
`--records`.

```sh
cargo +polyasm-stage1-llvm -Z unstable-options build --lib \
  --package wasm-direct-example-tensor-guest --profile release --features works \
  --target polyasm64-unknown-unknown \
  --config 'target.polyasm64-unknown-unknown.rustflags=["-Zcodegen-backend=llvm"]' \
  --target-dir target/tensor/guest --artifact-dir target/tensor/artifacts
wasm-direct --edma-kind blocking bench --namespace '^tensor$' \
  --name '^(?:matmul|fused|dot|cube|hypercube|swiglu|attention|elementary)$' \
  --output-directory target/tensor/criterion \
  target/tensor/artifacts/wasm_direct_example_tensor_guest.poly
```

The example has two crates:

| Crate                                        | Role                                                                                                                                                         |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`wasm-direct-example-tensor-guest`](guest/) | The kernels, the network workloads and the portable transcendentals as one `no_std` library; with `works`, one work per workload                             |
| [`wasm-direct-example-tensor`](runner/)      | The runner: the guest build, the machine availability the placement chooses from, the RNGD lowering settings and the settings of one `wasm-direct bench` run |

The guest is plain Rust. Every work reads its seed through a black box, so
every target computes the whole workload.

## Works

| Work                | Workload                                                             |
| ------------------- | -------------------------------------------------------------------- |
| `tensor/matmul`     | Tiled 8x8 matrix product                                             |
| `tensor/fused`      | `left * scale + right` over an 8x8 matrix                            |
| `tensor/dot`        | Dot product of two 8x8 matrices                                      |
| `tensor/cube`       | Sum of an 8x8x8 cube                                                 |
| `tensor/hypercube`  | Sum of a reversed-axis 8x8x8x8 hypercube                             |
| `tensor/swiglu`     | Residual SwiGLU block and classification head over generated weights |
| `tensor/attention`  | One grouped-query decode step over 32 cached tokens                  |
| `tensor/elementary` | `exp + pow + sin + cos + sqrt` at one argument                       |

## Grid works

Beside the eight works, the guest publishes the grid of every workload under
the `tensor` namespace, named `<work>[-<mode>]-<size>[-1000-x]`. Every extent
and seed arrives at run time through a volatile read of a zero word, every
input lives in the state the first run of its work builds, and every work
answers its result to the benchmarker; the thousand runs of a reduction chain
through their sums.

| Works                                                       | Grid                                                                                                                                       |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `matmul-<type>-<alignment>-<shape>-<edge>[-1000-x]`         | `i-32`, `i-64`, `f-32`, `f-64`; `aligned`, `unaligned`; square, tall (4s by s by s/4), wide (s/4 by s by 4s) and vector (s by s by 1) products from 1 to 2048 |
| `fused-<type>-<alignment>-<count>[-1000-x]`                 | `left * 13 + right` over 0 to 4194304 elements                                                                                             |
| `dot-<type>-<alignment>-<count>[-1000-x]`                   | the dot product over 0 to 4194304 elements                                                                                                 |
| `cube-<type>-<alignment>-<edge>[-1000-x]`                   | the sum of a cube of edge 1 to 161                                                                                                         |
| `hypercube-<type>-<alignment>-<edge>[-1000-x]`              | the sum of a reversed-axis hypercube of edge 1 to 45                                                                                       |
| `swiglu-<stage>-<tokens>-<width>[-1000-x]`                  | the gate, up, SiLU, down and head stages and the whole block over 1 and 16 tokens of width 16 to 1024, hidden width four times the width  |
| `attention-<kind>-<head width>-<tokens>[-1000-x]`           | the decode step over 1 to 4096 cached tokens and the prefill of 1 to 512 tokens, head width 8 and 64, two key-value and four query heads |
| `elementary-<function>-<count>[-1000-x]`                    | `exp`, `pow`, `sin`, `cos`, `sqrt` and their sum over 1 to 262144 levels                                                                   |

Element counts cover 0, 1, 8, 13, 64, 100, 1000, 4096, 16384, 262144 and
4194304; 13 and 100 stand off the vector width and off the power of two. A
work runs a thousand times in a row at every size below the largest of its
list, the product shapes at edges up to 32.

## Options

| Option                                     | Environment                                              | Default                                                                                       |
| ------------------------------------------ | -------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `--target`                                 | `TENSOR_TARGET`                                          | `polyasm64-unknown-unknown` (also `polyasm32-unknown-unknown`, `host`)                        |
| `--toolchain`                              | `POLYASM_TOOLCHAIN`                                      | `polyasm-stage1-llvm`                                                                         |
| `--backend`                                | `TENSOR_BACKEND`                                         | `llvm` (also `cranelift`)                                                                     |
| `--guest`                                  | `TENSOR_GUEST`                                           | the guest build                                                                               |
| `--guest-build`, `--artifacts`             | `TENSOR_GUEST_BUILD`, `TENSOR_ARTIFACTS`                 | `target/tensor/guest`, `target/tensor/artifacts`                                              |
| `--works`                                  | `TENSOR_WORKS`                                           | every work                                                                                    |
| `--available`                              | `TENSOR_AVAILABLE`                                       | every machine crate: `npu,cuda,gpu,dpu,linux,ebpf,ubpf,verilog,shader,wasm,polyasm,qemu,host` |
| `--loops-proved`, `--loops-max-table-arms` | `POLYTIME_LOOPS_PROVED`, `POLYTIME_LOOPS_MAX_TABLE_ARMS` | `true`, the loops plugin's ceiling                                                            |
| `--npu-store`                              | `TENSOR_NPU_STORE`                                       | `target/tensor/npu`                                                                           |
| `--npu-pes`                                | `TENSOR_NPU_PES`                                         | 1                                                                                             |
| `--warm-entries`                           | `TENSOR_WARM_ENTRIES`                                    | 4                                                                                             |
| `--sample-size`                            | `TENSOR_SAMPLE_SIZE`                                     | 10                                                                                            |
| `--warmup-time`, `--measurement-time`      | `TENSOR_WARMUP_TIME`, `TENSOR_MEASUREMENT_TIME`          | `1s`, `1s`                                                                                    |
| `--records`                                | `TENSOR_RECORDS`                                         | `target/tensor/criterion`                                                                     |
| `--output`                                 | `TENSOR_OUTPUT`                                          | `/dev/stdout`                                                                                 |
| `--wasm-direct`                            | `WASM_DIRECT`                                            | `wasm-direct` built through `cargo run`                                                       |
| `--cargo`                                  | command line alone                                       | `cargo`                                                                                       |
| `--target-dir`                             | `CARGO_TARGET_DIR`                                       | `target`                                                                                      |

The `wasm-direct` build of the runner carries the `bench`, `dylib-polytime`
and `runtime-jit` features. `--target host` builds the guest as a native
library with `works,unwind`. The toolchain's `rustc` matches the workspace
`rust-version` and the language features `wasm-direct-core` uses. Log level
and export follow the options of the `wasm_direct_core::RuntimeBuilder` the
runner flattens.

```sh
just example tensor --works matmul,swiglu --sample-size 50
just example tensor --target host
```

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
handles partial edges; `typed` fixes compatible matrix axes at compile time,
and `product` multiplies `i32`, `i64`, `f32` and `f64` matrices as `typed`
does with `*` and `+`, on PolyASM through the product of the matrix
extension set; every grid matrix product runs through `product`. The free
function `product` carries the dot product of those four types as `dot`
does, on PolyASM through the dot product of the matrix extension set, whose
machine sums in the order of its vectors; every grid dot product runs
through it. The free function `sum` carries the sum of the elements of those
four types as `fold` does with `+`, on PolyASM through the sum of the matrix
extension set over the storage of the tensor; every grid cube and hypercube
sums through it. Input, accumulation and output types are independent, and every operation
keeps its documented reduction order.

`math` also holds encoded linear projection, embeddings, RMSNorm, split-half
RoPE, grouped-query attention with KV caches, SwiGLU, residual decoder
blocks, greedy sampling, and `math::learning` with softmax cross entropy,
linear-layer gradients and SGD. `decoder::Math` selects the transcendentals
of a target; `elementary::Portable` computes them with core arithmetic, and
the guest's `elementary` module publishes that policy.

## Architecture references

Storage, compute tiles, mixed static and runtime shapes and accumulator
types follow [cuTile Rust: Tensors and Tiles](https://nvlabs.github.io/cutile-rs/main/guide/tensors-and-tiles.html).
The separation of arithmetic and backend execution draws on
[furiosa-opt's virtual ISA library](https://github.com/furiosa-ai/furiosa-opt/blob/main/furiosa-opt-std/src/lib.rs).
Both projects stand outside the dependency graph.
