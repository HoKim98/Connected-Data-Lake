# Stage lowering on the card

A replayed stage ([REPLAY_STAGES.md](REPLAY_STAGES.md)) compiles to one static TUC command schedule. Every row runs as unit commands: TUC EXEC on the DPE, vector and tensor units with Main and Sub images placed by LOADSFR and SETSFR, DMA_W tensor descriptors for data movement, WAIT on EXEC IDs and DMA tags. The PE core resolves the run-time fields, submits the command batches and waits; it runs zero compute programs.

- plan (`replay::plan`): descriptor folds of [REPLAY_STAGES.md](REPLAY_STAGES.md)
- steps (`replay::Planned::schedule`): a matrix row of depth one with FP32 factors and output becomes a `MapBinary` product with broadcast factors; a `Scatter` of one index the call passes in memory becomes a copy at that index (`rows::Index`); a `Reduce` into FP64 that one FP32 conversion reads writes FP32; the RMS chain `bf16(γ · bf16(f32(x) · rsqrt(mean(f32(x)²) + ε)))` becomes one `Normalize` row; the SiLU gating chain `bf16(bf16(f32(g) · sigmoid(f32(g))) · u)` becomes one `Gated` row; a sum `y = gemm + r` after a one-row matrix row (M = 1, no bias) becomes that row's bias; a matrix row's FP32 temporary that one BF16 conversion of its element order alone reads becomes its BF16 output (bit-equal); a zeroed allocation rows write whole before a read takes no clearing; overlapping stores of the stage's code join into one store
- compile (`rows::compile`): each row takes the first unit program whose rules hold, from the tables of `dma`, `vector`, `reduce` and `dpe` (`rows::programs`); a store takes the engine's own DMA program; a stage with rows every program leaves answers each such form once, at its first step
- vector chains: consecutive elementwise rows over one index space (`vector::chain_length`: every row past the first names no run-time index and reads bytes a chain row ahead of it writes through that row's own output view alone; at most `CHAIN_ROWS`) compile as one vector kernel at the first row (`vector::chain_program`): one walk over every outside input (each loaded once) and every output, a chain row's output read from its run in slice SRAM; an arena output no step outside the chain and no other cluster's step (`rows::compile_kept`) reads stays in slice SRAM alone, every other output goes back to its place (outputs apart side by side on tags of their own); the chain's other rows compile to empty units. The stage order (`rows::chained_order`) brings a row that extends a chain from the `CHAIN_LOOKAHEAD` steps past it up to the chain where the rows it passes touch other bytes, else puts those rows ahead of the chain where they touch other bytes than its rows; guards, stores and barriers keep their places
- lower (`rows::Compiled::lower`): the data blocks (descriptors, Main and Sub images, page tables), the batch table and the relocation groups in the text; scratch and constants in linear memory after the arena; a stage whose text passes `rows::TEXT_BYTES` (0xe0000) of the task program's 1 MiB PE SPM (`runtime::wire::load`) lowers as a segmented text (below); `replay::schedulable` takes every plan whose text fits

The unit-program interface (`rows::{Form, View, Address, Base, Index, Cell, Dma, Unit, Program}`): a program reads the row's form (operation kind, ranks, extents, strides, encodings, roles, attributes) and appends commands whose cells and descriptor fields name symbolic addresses: linear memory, an invocation word's port or value, a schedule block (PE-local, or in the lead PE's global window), scratch or a constant, each with an addend and an optional entry index. Rules choose by the form alone.

## Stage text

- bases: X20 linear memory, X25 the invocation words below the register file, X26 the text's data (`ADR`), X27 the lead PE window `((([0xfffe0]+0x80)<<3)+([0xfffe8]&3))<<29` on fused PEs
- relocation groups: one group per base (linear, each word, each value, blocks, global blocks): a header with the base its fields hold and its (field, addend) pairs; a group whose base equals the held one keeps its fields, any other writes every field and cleans its line (`DC CVAC`)
- indexed fields: base + addend + scale · the integer (4 or 8 bytes) at an invocation word's guest address, or in linear memory, plus an offset; a record is (field, kind word, addend, the integer's kind word, offset, bytes, scale); an entry integer resolves at entry, a late integer (one a step writes) at a gate inside its span: from the step after the integer's last writer before the consumer (or the last landing between them) through the consumer; the spans take the fewest gates, each span in the order of its last step taking that step where no gate stands inside it yet, so integers that rows write one after another share one gate ahead of their first reader
- gates: a `GATE` header (`1 << 26 | records << 32`) drains the queue, reads each guard's integer (1, 2, 4 or 8 bytes, its width word) and answers `TRAPPED` (the call runs its CPU body) for one outside `low..=high` or equal to an excepted value, then resolves the late fields: a step that opens a segment patches its area copy before the segment's load, any other step the loaded window; X1..X4 keep X9..X12 meanwhile
- skips: a `SKIP` header (`1 << 27 | record << 32`) drains the queue and reads its integer; one outside `low..=high` or equal to an excepted value moves the table cursor to its landing (record: kind word, offset, bytes, low, high, landing offset, excepted count and values); the gate and skip records of a segmented text sit in its area beside the batch table
- pass ends: an `AGAIN` header (`1 << 29`, a skip record) moves the cursor back to its landing where the integer lies inside `low..=high` and equals no excepted value (`Step::Again`, the end of a loop pass of [LOOP_PASSES.md](LOOP_PASSES.md)); the landing's gate runs again on every pass
- settled reads: a gate or a skip whose integers every path into it leaves unwritten since its last drain (the steps back to that drain in order, past each landing the path of every forward skip to it that reads at once; `rows::unwritten`) carries `SETTLED` (`1 << 30`) and reads at once; a pass end always drains, and a gate of a segmented text with late fields drains, so its patches meet a window free of segment loads
- landings: a landing marks the table offset its skips move to; a skip in another segment of a segmented text moves to the landing's trampoline past the table's end (one batch of the landing segment's `DMA_W` load and `WAIT`, then a `JUMP` header, `1 << 28 | offset << 32`, which drains the queue before the landing's first batch); the skips and landings at one command position part its gate records (a step before a skip resolves ahead of it, a landing and the steps after it past it); a late field whose consumer follows a landing past its gate takes its gate at that landing; every cluster holds every skip and landing
- batches: at most 31 commands and 32 operand cells, the cell halves alternating; a batch goes out once every command but the previous batch's has issued (`(tail − head) mod 64` at most the previous batch's count), so two batches fill at most 62 ring entries; one `DSB` and the tail store publish it
- end: the queue drains (head equals tail); a wait past `0x1000000` polls records `{count, head \| tail << 8}` at `0x40ffe0` and answers 37
- profile: layout `profile` adds a mark after each step: the queue drains and the step's ticks since the last mark add to its `{count, ticks}` pair; layout `profile` "kinds" gives each program and row one pair, which resident timing reads through the lead PE window

Every data and table address is PE-local, so LOADSFR reads Main images from the text and the lead PE's DMA engine reads descriptors there; the other fused PEs read them through the global window.

## Segmented text

A stage of any length runs as one task program: its schedule bytes live in linear memory and pass through one SPM window.

- segments: consecutive steps whose blocks fit the window together (`Compiled::segments`); the window holds 512 KiB, or the widest step's blocks, up to `TEXT_BYTES` less 64 KiB (832 KiB), and the whole segmented text stays within `TEXT_BYTES`
- text: the entry, one 256-byte load descriptor per segment and the window; the text relocation groups patch the load descriptors (source: the segment image in linear memory, destination: the window)
- area: linear memory past the constants: a 256-byte header whose first word is the coherence word, each segment's image (its blocks at their window places, padded to 8 KiB), the batch table, and the area's relocation groups with their held bases
- load: each segment starts with `DMA_W` (slot 0, tag 1, 8 KiB fragments) of its image into the window and `WAIT` on tag 1; every row before it has retired its commands, so the window is free
- coherence: the entry reads the coherence word through the Device map; a word other than 1 (a freshly written area) invalidates every cached line of the area at the write-back alias (`DC IVAC`), then writes 1 and cleans it; the area's fields, held bases and the batch table go through the alias, each patched field cleaned to memory (`DC CVAC`) for the DMA engines
- submit: the batch submitter reads the batch table at the alias

The PE copies a task program into its SPM slot with DMA and cleans and invalidates the slot's lines afterwards (`pe_bootstrap::program_clean`, `place_clean`: `DC CIVAC`), so the core reads the program's data from the copy.

## Measurements (one card, npu:0:0-3)

- Qwen2.5-0.5B decode-layer stage (callee 776), its 72-byte result store alone: status 0, the structure with three relocated pointer fields bit-equal to the host, 4.21 µs per call
- the decode-layer stage whole: 33 rows and one store of the dma, vector-maps, vector-reductions and dpe programs, 758 commands in 30 batches, 180 KB text: 286.7 µs per call, first call 342.6 µs, status 0
- the decode-layer stage whole with the RMS chain as rows: 43 rows and one store, 815 commands, 205 KB text: 298.3 µs per call, first call 360.5 µs, status 0; KV cache outputs and the result structure bit-equal to the traced CPU rows, hidden output relative L2 1.45e-3
- the same stage's planned steps: 33 rows and one store with the matrix-body rewrites, 30 rows and one store without them (traced: 71 rows, 7 stores)
- Qwen2.5-0.5B whole decode model (callee 773, 24 layers) as a segmented text: 717 steps, 627 batches, 16630 commands, 21328 run-time fields, text 529656 bytes, area 2.9 MB: 6503 µs per call, first call 10373 µs, status 0; per step: matrix products 5422 µs (gate/up 32, down 56, P·V with FP32 probabilities 37, Q/O 15.5, K/V 14.3 µs each), vector maps 908 µs, Normalize 338 µs (6.9 each), DMA copies 540 µs, Softmax 188 µs
- the decode-layer stage in 64 KiB segments: 266.9 µs per call, status 0, every output equal to the planned rows (KV bit-equal, hidden relative L2 6.8e-4)
- Qwen2.5-0.5B prefill model (128 tokens): 837 steps, 32007 commands, text 529400 bytes; every row a unit program
- Llama-3.1-8B decode model (32 layers): 1108 steps, 88870 commands, text 533144 bytes, area 16 MB

`benchmarks/rngd-schedule-*`, `benchmarks/rngd-integrate-*`.

## Stage over both PE clusters

A card's eight PEs form two fused clusters of four (`npu:0:0-3`, `npu:0:4-7`). A stage spans the clusters its layout names (`schedule_clusters`), else the stage's or the deployment's `clusters_per_chip`, else the target's (`Target::groups`: `pe_count / cluster_width`, two on RNGD; `descriptor.rs`). A warm-up deployment's `clusters_per_chip` counts the clusters the placement's PEs fill (`RngdMachine::pes` over `CLUSTER_PES`, both at the default `machine::PES` of 8; `compile.rs`). The lease opens every group of the stage, one task a cluster, run side by side.

- dealing: `clusters::split` gives each cluster a part of a row along one axis: a `Gemm` along its outermost batch axis of two or more points, else its rows from 32 on, else its channels from 256 on in runs of 64 (B's block exponents part with B's channels, a block encoding on whole blocks); `MapUnary`, `MapBinary`, `MapTernary`, `Gated`, `Select`, `Convert` of 64 Ki elements or more along the outermost output axis every operand walks or broadcasts; `Softmax` and `Normalize` (RMS, layer) along the outermost axis before the last; `Attend` over whole KV heads with their query-head groups and sinks; an elementwise row below 64 Ki elements over a parted row's whole output along that row's parts (`clusters::follow`: the gate's `SiLU`, `SiLU × up`); every part compiles as the whole row would; every guard runs on every cluster, every store on cluster 0; any other row runs whole on the cluster with the least work since the last barrier (operand bytes plus `STEP_WEIGHT`) among those it meets no other cluster's bytes on, else on cluster 0; a guard and a late index read their integer's bytes
- barriers: a `Step::Barrier` stands before a step where a cluster reads or writes bytes another cluster wrote, or writes bytes another cluster read, since the last barrier (spans by base: linear offsets, invocation words; an index read at run time covers its whole base)
- meeting words: one u64 per cluster at `Sync::at` in linear memory, zero at load; a barrier drains the cluster's queue, adds one to its word through the Device map and polls every other word until it reaches its own
- texts: each cluster's steps compile to their own schedule (`rows::compile`) and text (`Compiled::lower_synced`); scratch, constants and segmented areas of cluster c sit past cluster c − 1's, the meeting words ahead of them all; cluster c's callable runs its own text behind the stage's entry (`descriptor.rs` cluster tasks)

| One card, npu:0:0-7 (`benchmarks/rngd-cluster-stages-*`)                                               | Result                                                                            |
| ------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- |
| Qwen2.5-0.5B decode model (callee 776), 289 barriers                                                   | 6038 µs per call, status 0, layer-0 KV bit-equal to the planned host rows         |
| Qwen2.5-0.5B 1024-token prefill model (callee 783), plain walks                                        | 219.0 ms per call; one cluster 346.3 ms; agreement equal to the one-cluster run's |
| the same prefill with the refined walks of [DPE_SCHEDULES.md](DPE_SCHEDULES.md) and BF16 probabilities | 106.7 ms per call, status 0                                                       |
| Qwen2.5-0.5B-Instruct model stages (callee 679), prompt 128 (`rngd-qwen-gateway-*`)                    | decode 5.9, prefill 14.8 ms a call; one cluster 10.2, 58.9 ms                     |

## Accumulation order of the matrix walks

`dpe::form` follows the dispatch of `emit_callable_shared`: compiled blocks per K, then the run-time admissions (rows, channels per slice, 32-byte bases and strides). `dpe::order` gives the arithmetic of the chosen walk:

- stationary, narrow and streamed walks: one part of K; K groups: the slice chunks (`Chunks::of`), K = 1152 as 256 + 7 × 128, K = 7936 as 6 × 1024 + 2 × 896.
- a part: MAC roots of `2^depth` products, depth from the walk's Main image (`+0xe9` = 4, 16 products), each root by the rule of [MAC_FP32](MAC_FP32.md), the roots one FP32 chain in K order; the parts one FP32 chain in slice order.
- BF16 output: the FP32 sum rounded to nearest even.

`Order::dot` computes this; the order depends on the walk the call takes, so the dispatch inputs (M bucket, N, K, alignment) decide it beside dtype and K. A root sum narrower than 24 bits rounds with exponent `shift + scale` (`numerics::root`). Over 50 drawn shapes (K 53..8192, M 1..180) every output of the walks agrees bit for bit with `Order::dot` (`benchmarks/numerics-*`).

```sh
rg -n 'pub fn compile|pub fn lower|pub fn lower_synced|fn base_value|pub type Program|pub struct Unit|pub struct Sync' contrib/polytime-machine-npu/src/compiler/lower/rngd/rows.rs
rg -n 'pub fn split|fn cuts|fn spans' contrib/polytime-machine-npu/src/compiler/lower/rngd/clusters.rs
rg -n 'pub fn schedule|fn entry_indices|fn narrow_reductions|fn normalize_chains|fn whole_writes' contrib/polytime-machine-npu/src/compiler/lower/rngd/replay.rs
```
