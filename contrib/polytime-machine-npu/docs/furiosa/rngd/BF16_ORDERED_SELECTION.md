# Ordered BF16 selection

`services/ai-inference/protocol/src/sampling.rs` orders BF16 values with a
16-bit unsigned key. Both signed zeros map to0x8000. A positive encoding b
maps to `b ^ 0x8000`; a negative encoding maps to `!b + 1` with16-bit wrapping.
This is the numerical order for finite values and infinities, with equal zeros.
Magnitude bits above0x7f80 identify NaNs;0x7f80 identifies infinity.

Qwen's ordinary Rust token selection reduces these keys to their maximum.
It then finds the first matching encoding, preserving equal-logit token order.
The probability maximum pass admits negative infinity and requires a finite
final maximum. The exponential and16-lane FP32 denominator stay identical.

Rounded probabilities are nonnegative FP32 values. Their unsigned32-bit
encodings have the same order as their values. The top-k heap compares these
encodings and expands the selected entries to FP32 before the logarithm.
Both BF16 rounding operations and heap tie decisions retain their order.

Qwen passes its greedy maximum to `bf16_greedy`. That entry scans the
remaining padded vocabulary and then uses the same denominator body.
The exponential table first marks distinct encodings with integer1.
A separate pass fills those entries with FP32 exponentials, and the16-lane
sum reads them directly. After summation the used slots hold the final
positive probability encodings directly.

The Qwen build uses the command in [LLVM_INTEGER_WIDTH.md](LLVM_INTEGER_WIDTH.md).
Pass the current crate's11 `.rcgu.o` roots and151 dependency bitcode modules
to the emitter with `--llvm-entry 18qwen2_5_0_5b_guest13polyasm_entry` and
`--llvm-merge-functions=false`. Place the resulting complete product in the
gateway watcher and the deployment's ordinary source-library path together.

CPU sampling before this change used the same VM and16 HTTP requests.
The8-second `cpu-clock` capture recorded7593 samples at997Hz.
The BF16 probability routine held7.88% of all sampled CPU time and
`decode_step` held2.66%; the ring polling thread dominated the remaining time.
Result directory: `experiments/rngd-gateway-20260929T090842`.
