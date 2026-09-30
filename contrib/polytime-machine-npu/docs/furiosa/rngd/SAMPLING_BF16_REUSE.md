# BF16 exponential and probability reuse

`services/ai-inference/protocol/src/sampling.rs::bf16` computes the maximum
of one logit row, then creates65536 integer slots indexed by each BF16 encoding.
Each slot initially contains zero. A discovery pass marks the first occurrence
of encoding b with integer1 and records b once. A separate pass writes the
FP32 bits of `exp(f32::from_bits(u32::from(b) << 16) - maximum)` for those encodings.
The accumulation pass reads populated slots directly.
The table belongs to one row and its fixed maximum.

The initial maximum pass handles input NaNs. A finite maximum gives each
remaining exponential a numeric result, including zero for negative infinity.
Discovery finishes before evaluation, so an evaluated zero stays an ordinary FP32 zero.
The16 accumulation lanes consume the original unrounded FP32 exponentials
directly from consecutive16-element logit chunks. The trailing elements keep
their separate FP32 sum. A list records each encoding on its first encounter.
After the denominator is complete, each recorded slot becomes
`rounded_bf16(rounded_bf16(exp_value) / sum)` exactly once.
The heap scans the original token order and reads normalized slots by encoding.
This preserves both BF16 boundaries, accumulation order and heap tie behavior.

This representation reuses evaluations of identical mathematical operands.
The BF16 encoding determines the table extent independently of model vocabulary,
hardware, request text and selected token.
Ordinary Rust CPU execution and offloaded serving use the same sampling body.
Qwen reuses its greedy maximum through the entry described in
[BF16_ORDERED_SELECTION.md](BF16_ORDERED_SELECTION.md).

Related arithmetic and ordering:
[SAMPLING_BF16_BOUNDARIES.md](SAMPLING_BF16_BOUNDARIES.md),
[SAMPLING_TOPK_ORDER.md](SAMPLING_TOPK_ORDER.md).
