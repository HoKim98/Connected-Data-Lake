# DPE walk refinements

Refinements of the walks [DPE_SCHEDULES.md](DPE_SCHEDULES.md) names (`native_matmul/schedule.rs`).

| Rule                                                                                                                                                                                                                              | Walk                 | Effect                                                                                   |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | ---------------------------------------------------------------------------------------- |
| one panel without vector steps loads its TRF once for every row block; block b + 1's rows enter once block b's DPE pass leaves the input buffer, and block b's gather and rows run on tags of their own beside that pass          | stationary, K groups | Q·Kᵀ and P·V take one TRF load and one weight wait per call                              |
| eight accumulator entries (64 channels per slice) for K up to 256 over 64 rows or more                                                                                                                                            | stationary           | a row's FP32 packets leave a slice as one 256-byte piece: a quarter of the gather pieces |
| fused PEs part the rows where one PE's 64 slices hold every channel (64 rows per PE or more, no phased rows): each PE holds every channel and takes its own share of each row block; the vector epilogue reads each PE's own rows | stationary, K groups | small N (K/V projections, P·V) runs on every slice                                       |
| a K rest of fewer than 64 columns per short slice lands in one slice (`Chunks::of_tail`: K = 1088 as 4 × 256 + 64 over eight slices); whole and short chunks move in fragments of their own widths                                | K groups             | 128- and 512-byte fragments in place of 32-byte ones                                     |
| K past 1024 over rows the PEs part runs as 1024-column parts on the stationary walk; each part's FP32 sums add to the parts' before through `Run::Rows` (`dpe::k_parts`)                                                          | stationary parts     | the input reaches each slice group once per part in place of every K group               |
| two panels without vector steps keep their weights in the two SRAM buffers (buffer b holds panel b) for every row block; the later blocks load their TRFs from the buffers alone                                                  | stationary, K groups | the weights cross HBM once per call in place of once per row block                       |
| block b + 1's rows enter once the last panel of block b leaves the input buffer; the previous pass's stores wait at the gather that rewrites their area                                                                           | stationary           | input rows and stores run beside the TRF load and the DPE pass                           |
| the stores run on tags of their own (9, 10, 11) and wait at the next pass's gather                                                                                                                                                | K groups             | stores run beside the next pass's weights, TRF load and DPE pass                         |

| Prefill form alone, one cluster npu:0:0-3, bit-equal to the planned host row (`benchmarks/rngd-cluster-stages-*`) | plain walks, µs           | refined walks, µs |
| ----------------------------------------------------------------------------------------------------------------- | ------------------------- | ----------------- |
| Q·Kᵀ [2,7,1024,64]×[2,7,64,1088] FP32 out                                                                         | 2595                      | 685               |
| P·V [2,7,1024,1088]×[2,7,1088,64], BF16 probabilities                                                             | 5558 (FP32 probabilities) | 1649              |
| K/V projection 1024×896→128 with bias                                                                             | 286                       | 72                |
| Q projection 1024×896→896 with bias / O projection                                                                | 320 / 277                 | 158 / 139         |
| down 1024×4864→896                                                                                                | 1883                      | 834               |
| gate, up 1024×896→4864                                                                                            | 674                       | 674               |

```sh
rg -n 'pub fn (stationary|groups|convert|softmax|patches|mask_table|stage_run|emit|mxfp4_gemv)|fn epilogue|ROW_SPLIT_ROWS|WIDE_ENTRIES' contrib/polytime-machine-npu/src/compiler/native_matmul/schedule.rs
rg -n 'fn of_tail|TAIL_COLUMNS' contrib/polytime-machine-npu/src/compiler/native_matmul/cross_slice.rs
rg -n 'pub fn (gemm|gemm_grouped|convolve|attend|walk_order)|PROGRAMS|fn k_parts|struct AttendSpace' contrib/polytime-machine-npu/src/compiler/lower/rngd/dpe.rs
rg -n 'pub fn (copy_runs|fill_run|mask_table|replicate)' contrib/polytime-machine-npu/src/compiler/native_matmul/schedule.rs
```
