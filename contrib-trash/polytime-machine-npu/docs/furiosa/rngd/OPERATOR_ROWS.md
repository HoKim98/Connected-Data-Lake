# Operator rows on the card

An operator row (`Gemm` through `Attend`, tags 5184..5202) names its operation by its opcode and its operands by the descriptor its register holds (`polyasm_format::operator`). On the card every row of a replayed stage compiles to unit commands of the stage's one static TUC command schedule ([LOWER_RNGD.md](LOWER_RNGD.md)): `polytime_machine_npu::compiler::lower::rngd::rows::compile` asks the unit programs in order and the first whose rules hold appends the row's commands. Rules read row kinds, ranks, extents, strides, encodings, roles and attributes alone.

| Rows                                                                                            | Unit programs (module, table `PROGRAMS`)                             |
| ----------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `Convert` within one encoding (copies, strided copies, transposes), `Gather`, `Scatter`, `Fill` | tensor DMA descriptor schedules (`lower::rngd::dma`)                 |
| `MapUnary`, `MapBinary`, `Select`, `Gated`, `Convert` across encodings                          | vector-unit Main images over slice SRAM runs (`lower::rngd::vector`) |
| `Softmax`, `Normalize`, `Reduce`, `Rotate`                                                      | vector-unit row reductions (`lower::rngd::reduce`)                   |
| `Gemm`, `Attend`, element-transposing `Convert` from BF16 (128 elements or more a product)      | DPE walks (`lower::rngd::dpe`)                                       |

A program's interface (`rows::{Form, View, Address, Base, Index, Cell, Dma, Unit, Program}`): the row's form in, commands with their operand cells, data blocks (Main and Sub images, DMA descriptors, page tables), linear-memory scratch and constants out. The engine assigns ring slots and operand cells, places the blocks in the stage text and resolves the symbolic addresses at entry.

A stage whose rows some program leaves keeps its callee's CPU body: the gateway checks every stage plan (`replay::schedulable`) before it compiles, and the stage lowering answers `the stage has no command schedule` under layout `schedule_only` (on by default).

## Measurements (one card, npu:0:0-3, each row alone through the engine, inputs from the host's state before the row)

| Row (Qwen2.5-0.5B decode layer)                                                            | Program          | µs per call     | Agreement with the host              |
| ------------------------------------------------------------------------------------------ | ---------------- | --------------- | ------------------------------------ |
| `Gemm` 1×896·896×4864 → BF16 (down 4864×896 with the residual as bias)                     | dpe gemm         | 30.4 (54.1)     | bit-equal                            |
| `Gemm` 1×896·896×896 with bias (Q, O with the residual) / ·896×128 with bias (K, V)        | dpe gemm         | 15.4 / 14.0     | bit-equal                            |
| `Gemm` Q·Kᵀ 2×7×64·64×1088 → FP32                                                          | dpe gemm         | 11.7            | relative L2 3.0e-8                   |
| `Gemm` identity transpose of V, 2×64×1088                                                  | dpe gemm         | 24.4            | bit-equal                            |
| `Gemm` P·V part 2×7×544·544×64, FP32 A rounded to BF16                                     | dpe gemm         | 16.7            | cosine 0.999998                      |
| masked `Softmax`, FP32 14 × 1088                                                           | vector-softmax   | 9.2             | relative L2 4.7e-7                   |
| `Normalize` RMS, BF16 896                                                                  | vector-normalize | 6.4-7.5         | 896 of 896 bit-equal (label `rows1`) |
| `Gated` SiLU, BF16 4864                                                                    | vector-maps      | 4.6             | bit-equal                            |
| `MapBinary`, `MapUnary`, `Convert` across encodings (RoPE products, sums, Neg, F32 → BF16) | vector-maps      | 2.0-3.3         | bit-equal                            |
| `Convert` within BF16: RoPE halves, KV cache copy 278 KB, KV row at the entry index        | dma              | 1.0 / 2.4 / 1.9 | bit-equal                            |
| the stage's 72-byte result store                                                           | engine store     | 4.2             | bit-equal                            |

The whole layer as one schedule:

| Schedule                                                                                                | µs per call              | Agreement with the traced CPU rows                                                                                        |
| ------------------------------------------------------------------------------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| RMS chain as rows: 43 rows and one store, 815 commands                                                  | 298.3 (first call 360.5) | KV cache outputs bit-equal, result structure bit-equal, hidden output relative L2 1.45e-3                                 |
| RMS chain folded to `Normalize`: 33 rows and one store, 758 commands                                    | 286.7 (first call 342.6) | the stage's `Normalize` rows answer outputs apart from the host (relative L2 1.21); the same row alone agrees bit for bit |

The traced P·V product (`Gemm` 2×7×1×1088 FP32 · 2×7×1088×64 BF16 → BF16, 51 µs) answers relative L2 0.475 when it runs alone on the host's state; inside the whole stage the layer agrees.

`benchmarks/rngd-schedule-*`.

## Stage composition

- `rows::alternate` turns a stage text's Main images onto Main contexts 0 and 1 in turn, as the supplied tasks do: each image a step loads goes to the context the latest EXEC leaves, its SETSFR fields and EXEC words follow it, and the WAIT after an EXEC moves past the next image's LOADSFR and SETSFR to stand ahead of the next EXEC, so that image loads while the EXEC runs. A step that names Main context 1 itself keeps the order of its own images up to its last use of context 1 and trades their two contexts when its first image would load into the context the latest EXEC leaves; the images it loads past that use take their turns as above. A stage where a step sets or runs an image another step loaded keeps every context.
- A BF16 run into register-file rows (a projection's bias, a normalization's gain) takes the Sub register-file load (EXEC `0x241`: fetch size 8, flits = rows, words 4, geometry `0x100000800`, route `0x20`, row base and count at `+0x90/+0x92`), the load of the supplied tasks.

## Stage memory

- `trace.rs` observes each row's descriptor through `rows::Forms::observe` and keeps the distinct forms of the stage plan (`operator_forms`, `rows::form_label`).
- An evaluating walk runs a `Gemm` row of `PARTED_MACS` multiply-adds or more over the host's threads, each part the same row over its own output rows of A and Y, so every output element takes the same arithmetic in the same order: the Llama-3.1-8B prompt-128 prefill walk takes 237 s in place of 2304 s, and its round serves the official ids (3/4 rows equal, the fourth parting on a near tie of logprobs -2.34 and -2.31).
- The schedule places its scratch span and the programs' constants after the arena and the planner's constants; the load writes the constants.
