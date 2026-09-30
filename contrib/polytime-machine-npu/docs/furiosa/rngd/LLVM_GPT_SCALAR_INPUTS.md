# GPT scalar inputs in the LLVM frontend
The GPT gateway exposed scalar-lowering faults on 2026-09-29.
The implementation resides in `contrib/polytime-frontend-llvm/src/lower.rs`.

## Narrow arithmetic

`sampling::ordered_bf16` computes `((bits as i16) >> 15) as u16`.
LLVM expresses this as an arithmetic shift of i16. A zero-extended load
followed by a 32-bit arithmetic shift produces 1 for a negative BF16 value.
The required i16 result is 0xffff. The old maximum scan retained negative
infinity even when token 200005 held BF16 0xbf0d, a finite value.
The live `bf16_with_maximum` call received maximum 0xff800000.

`arithmetic_operand` now seats the declared integer width before right shifts,
division and remainder. A left shift by 32-width followed by the matching
signed or unsigned right shift supplies the operand. Immediate right shifts
use the same preparation. The general register form prepares both division
operands and retains their register ownership through preparation.
The `umin/umax/smin/smax` intrinsics use the same declared-width preparation.
BF16 maximum keys use unsigned i16 comparison, including keys whose producing
arithmetic filled the upper 16 bits. The 12,840,186-byte image seats those keys.

## Floating parameter spills

`Portable::sin_cos` retains its angle parameter across intermediate arithmetic.
The prologue moved the argument into f29; the spill class map lacked its type.
Eviction stored x29 and reloaded x8, while the sign extraction read f8.
This changed sine signs in the generated YaRN table. At position 1, pair 2,
the observed sine was -0.6171875 after BF16 magnitude scaling.
The positive source angle requires a positive sine at that position.

The prologue now records each scalar parameter's width and register bank
before assigning incoming fields. Eviction and reload consume that class.
The ordinary Rust trigonometric function and model formula retain their roles.
The scalar image restores pair 2 sine to +0.6171875 in the VM. Read the paths:
```sh
rg -n 'fn arithmetic|fn arithmetic_operand|fn folded|classes.insert|fn surrender' contrib/polytime-frontend-llvm/src/lower.rs
rg -n 'ordered_bf16|bf16_with_maximum' services/ai-inference/protocol/src/sampling.rs
rg -n 'fn sin_cos|frequencies|rope.extend' crates/wasm-direct-core/src/math/elementary.rs examples/ai-inference/gpt-oss-120b/guest/src/stage_model.rs
```
