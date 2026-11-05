# Elementary rows

The ISO C `<math.h>` functions and the narrow float formats are registry rows
(tags 5154-5177), each one intrinsic of `core::polyasm::intrinsics` (`fexp32`,
`ftanh32`, `fpow64`, `f32_from_bf16`, ...). `Fexp32` keeps its own inline
exponential; every other row answers through `polytime_core::elementary`, so
the interpreter and the machine-host emitter give the same bits.

| Rows                                                                       | Banks               | Meaning                                                |
| -------------------------------------------------------------------------- | ------------------- | ------------------------------------------------------ |
| `Fexp64`, `Flog32/64`, `Fsin32/64`, `Fcos32/64`, `Ftanh32/64`, `Ferf32/64` | float, float        | `libm` crate function                                  |
| `Fround32/64`                                                              | float, float        | round half away from zero                              |
| `Fpow32/64`                                                                | float, float, float | `pow(lhs, rhs)`                                        |
| `F32FromF16`, `F32FromBf16`, `F32FromF8E4m3`, `F32FromF8E5m2`              | float, integer      | exact widening of the low bits                         |
| `F16FromF32`, `Bf16FromF32`, `F8E4m3FromF32`, `F8E5m2FromF32`              | integer, float      | nearest-even narrowing, PyTorch `c10` overflow and NaN |

A binary32 value lives in the low half of its register with the high half
clear; a narrow format's bits sit zero-extended in an integer register.

Host entries: `wasm-direct::polytime::elementary::<Row>` with the C ABI
`fn(u64) -> u64` (`fn(u64, u64) -> u64` for `Fpow`), published by
`wasm-direct-dylib-polytime` and called by the machine-host emitter with the
operand words as the registers hold them.

Lowering: both codegen backends lower an elementary intrinsic to a call of
`__polyasm_<name>`. `library::instruction` answers the row, and both
frontends write it in the call's place over the call's registers. `core`
reaches the rows through the same intrinsics: on PolyASM the bodies of
`core::intrinsics::{exp, log, sin, cos, pow}f{32, 64}` call `fexp32` ...
`fpow64`, and `f32::math::round` and `f64::math::round` call `fround32` and
`fround64` at run time. The Cranelift backend runs those bodies on PolyASM,
so every instruction name lives in `core::polyasm::intrinsics` alone. The
LLVM frontend reads an LLVM intrinsic of the same function (`llvm.exp.f32`,
`llvm.pow.f64`, ...) as the instruction of its width.

Guests reach the rows through `math::elementary::Elementary`, whose binary32
and binary64 impls on `target_abi = "polyasm"` specialise the portable bodies
to the instructions.
