# Data movement rows as DMA schedules

`polytime-machine-npu` `lower/rngd/dma.rs` (`PROGRAMS`, `plan`, `Plan::emit` into `rows::Unit`) compiles rows that move elements into tensor DMA commands: descriptors in PE-local blocks whose address fields the stage entry resolves, and per phase `DMA_W` steps (slot p: fused PE p's engine; one tag per step) and a `WAIT` per tag.

| Row                                            | Plan                                                                                                                                                                                                                   |
| ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Convert`, one encoding                        | Y's walk with X's strides: dense runs merge into fragments up to 8 KiB, broadcast axes take stride 0, a reversed axis takes inline deltas from its lowest point                                                        |
| `Fill`                                         | constant: a 4 KiB pattern every fragment reads; sequence: the reference's answer as a constant                                                                                                                         |
| `Gather` take (fault), `Scatter` take (assign) | stage the index bytes, shift three bytes per index into lookup tails (`v·256`), read `v·R` from the scale table (row v 256 bytes apart) into the take tails, then one indirect transfer per 32 indices and outer point |

The elementwise form (one index per element) whose index has extent one along the row's axis and walks at most one other axis takes the same phases with one element per index: the indirect side's selected axis steps by the table's stride along the walked axis (the pitch), so index i reaches `base + i·pitch + v·R` (a one-hot row: the class of each row, one transfer). `Delta::Held` reads `v·R` from memory (one i32 per index) in place of the stage, shift and scale phases; `Delta::Entry` takes one index the call's memory holds at entry, scaled by the stage entry into the tail's byte delta of the take's transfers (`rows::Index`, `rows::indirect`). Transfers of 16 KiB and more, or of 2 us of narrow fragments, split over the fused engines along their longest axis; the engines past the lead reach PE-local blocks through the lead window. `Plan::seconds` estimates a plan from the costs below.

## Hardware rules

- Descriptors in HBM or PE SPM serve the engines; one `WAIT` on a tag retires every slot carrying it.
- Tails hold i32 byte deltas: element i of the selected axis reaches `base + i·stride + delta[i]`; lists of 64 deltas sit in the executing PE's SPM.
- Fragments below 32 bytes write exactly their bytes at 50-310 ns each; one phase costs about 0.8 us; 128-byte runs at strides reach 24 GB/s on one engine and on four. `PROGRAMS` leave element transposes past `ELEMENT_FRAGMENTS` (4096) to the tensor and vector programs; `ELEMENT_PROGRAMS`, the last entry of `rows::programs`, takes every `Convert` those programs leave as element fragments over the four engines (the rotary table transpose [1, 1024, 32] FP32 of a 1024-token prefill: one `DMA_W`).

## Measurements (npu:0:0-3, every answer bit-equal to the CPU reference)

| Form                                                        | 4 engines / 1 engine, us | CPU, us                 |
| ----------------------------------------------------------- | ------------------------ | ----------------------- |
| copy 1.75 MiB BF16 / repeat_kv broadcast 1.9 MiB            | 5.19 / 17.5, 6.06 / 18.5 | 2308, 11700             |
| rope slice, cat halves, scalar fill / fill F32 4 MiB        | 0.78-0.84 / 18.4 (39.3)  | 0.08-6.2 / 1673         |
| head permute, 128 B runs (1.9 MiB) / transpose 64x128 BF16  | 79.4 / 83.2, 479 / 1416  | 4435, 30                |
| embedding rows 1 / 16 / 128 / 2048 of [8192,896] BF16       | 3.08 / 3.64 / 7.29 / 124 | 14 / 226 / 1798 / 28661 |
| KV append: index scaled / runtime delta / position at entry | 3.12 / 1.38 / 0.83       | 2.5                     |

`benchmarks/rngd-dma-forms-*`.

```sh
rg -n 'pub const PROGRAMS|pub fn plan|pub fn emit|fn take|fn spread|fn lay' contrib/polytime-machine-npu/src/compiler/lower/rngd/dma.rs
```
