# DPE products as static schedules

`lower/rngd/dpe.rs` (`PROGRAMS`: Gemm, GemmGrouped, Convolve, Attend) reads a row's form; `native_matmul/schedule.rs` resolves its TUC program at compile time into a `rows::Unit`: DMA_W descriptors whose address fields the stage entry writes, LOADSFR Main and TRF images, EXEC TRF `0x141`, DPE `0x27`/`0x2f`, vector `0x2b`/`0x20b`, WAIT per EXEC and tag.

| Form                                      | Rule                                     | Units                                                             |
| ----------------------------------------- | ---------------------------------------- | ----------------------------------------------------------------- |
| K ≤ 1024                                  | K in flits                               | stationary panels, two weight buffers, blocks of 128 rows         |
| K > 1024                                  | N a multiple of `8E·pes`                 | K groups of 8 or 16 slices; zero fills in 8 KiB fragments         |
| B along N; batch axes                     | finite BF16                              | identity product writes `Bᵀ`; B-broadcast axes join M             |
| FP32, E4M3, E5M2; MXFP4 B                 | rows of 32 B; K in 64s                   | vector conversion to BF16; pair table, exponent and dequant Mains |
| alpha, bias, route weight, slot sum, mask | runs per channel, row, phase or scalar   | pair Mains over the gathered FP32 sums                            |
| GemmGrouped                               | route at an invocation word              | weights at the route-indexed address; vector combine              |
| Convolve                                  | pointwise; stride = kernel, zero padding | Gemm over channels; one strided DMA of patch rows                 |
| Attend                                    | A ≤ 4096 in flits                        | scores, visibility runs, softmax Mains, `Vᵀ`, P·V                 |

Attend visibility: an FP32 table (`MASKED` = −2^120 outside, +0 inside) whose run for position `p` starts `p` entries before its origin, so the stage entry turns a length or position into the run's address (`rows::Index`, scale −4). One query (or a positions operand) takes the G heads of a KV head as rows; several queries take one head's queries as rows over eight phase tables, each one entry on and repeated once per eight rows.

Walk choice: `matrix.stationary`/`matrix.groups` cost-model estimates, else K groups for K = 1024 over 16 rows or more.

| Device rule                                                     | Use                                                       |
| --------------------------------------------------------------- | --------------------------------------------------------- |
| a fused PE's engine reads lead SCM through the lead window      | PEs 1..3 name blocks through `Base::Global`               |
| 4-byte fragments into slice SRAM keep every other word          | scalar patterns build in HBM, then 256 B fragments        |
| HBM into slice SRAM from 4 bytes past an 8-byte boundary shifts | run-time runs move to aligned scratch by 4-byte fragments |
| transfers of different tags run side by side on one engine      | a reader of another tag's bytes follows that tag's WAIT   |
| zero fills from lead SCM cost per fragment                      | 8 KiB fragments (P·V 2×7×1088×64: 56 µs)                  |

| One card (npu:0:0-3): Gemm bit-equal to the device model, Attend cosine to FP64 | µs                |
| ------------------------------------------------------------------------------- | ----------------- |
| Gemm 1×896×896 / 200×896×896 / 1×151936×896 BF16                                | 11.0 / 61.2 / 758 |
| Gemm 1×14336×4096 / 128×896×4864; MXFP4 1×2880×2880                             | 336 / 234; 183    |
| GemmGrouped 4 slots of 8 groups 2880×2880; Convolve 64→128 at 56×56             | 575; 307          |
| Attend decode 14/2 × 1088 (0.999997) / causal 256 × 256 (0.999997)              | 120 / 913         |

`benchmarks/rngd-dpe-products-*`.

## Walk refinements

| Rule                                                                                                                                                                                                                              | Walk                 | Effect                                                                                   |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | ---------------------------------------------------------------------------------------- |
| one panel without vector steps loads its TRF once for every row block; block b + 1's rows enter once block b's DPE pass leaves the input buffer, and block b's gather and rows run on tags of their own beside that pass          | stationary, K groups | Q·Kᵀ and P·V take one TRF load and one weight wait per call                              |
| eight accumulator entries (64 channels per slice) for K up to 256 over 64 rows or more                                                                                                                                            | stationary           | a row's FP32 packets leave a slice as one 256-byte piece: a quarter of the gather pieces |
| fused PEs part the rows where one PE's 64 slices hold every channel (64 rows per PE or more, no phased rows): each PE holds every channel and takes its own share of each row block; the vector epilogue reads each PE's own rows | stationary, K groups | small N (K/V projections, P·V) runs on every slice                                       |
| a K rest of fewer than 64 columns per short slice lands in one slice (`Chunks::of_tail`: K = 1088 as 4 × 256 + 64 over eight slices); whole and short chunks move in fragments of their own widths                                | K groups             | 128- and 512-byte fragments in place of 32-byte ones                                     |
| K past 1024 over rows the PEs part runs as 1024-column parts on the stationary walk; each part's FP32 sums add to the parts' before through `Run::Rows` (`dpe::k_parts`; `POLYTIME_K_PARTS=0` keeps the K-group walk)             | stationary parts     | the input reaches each slice group once per part in place of every K group               |

| Prefill form alone, one cluster npu:0:0-3, bit-equal to the planned host row (`benchmarks/rngd-round2-stages-*`) | plain walks, µs           | refined walks, µs |
| ---------------------------------------------------------------------------------------------------------------- | ------------------------- | ----------------- |
| Q·Kᵀ [2,7,1024,64]×[2,7,64,1088] FP32 out                                                                        | 2595                      | 685               |
| P·V [2,7,1024,1088]×[2,7,1088,64], BF16 probabilities                                                            | 5558 (FP32 probabilities) | 1649              |
| K/V projection 1024×896→128 with bias                                                                            | 286                       | 72                |
| Q projection 1024×896→896 with bias / O projection                                                               | 320 / 277                 | 158 / 139         |
| down 1024×4864→896                                                                                               | 1883                      | 834               |
| gate, up 1024×896→4864                                                                                           | 674                       | 674               |

```sh
rg -n 'pub fn (stationary|groups|convert|softmax|patches|mask_table|stage_run|emit)|fn epilogue|ROW_SPLIT_ROWS|WIDE_ENTRIES' contrib/polytime-machine-npu/src/compiler/native_matmul/schedule.rs
rg -n 'fn of_tail|TAIL_COLUMNS' contrib/polytime-machine-npu/src/compiler/native_matmul/cross_slice.rs
rg -n 'pub fn (gemm|gemm_grouped|convolve|attend|walk_order)|PROGRAMS|fn k_parts' contrib/polytime-machine-npu/src/compiler/lower/rngd/dpe.rs
```
