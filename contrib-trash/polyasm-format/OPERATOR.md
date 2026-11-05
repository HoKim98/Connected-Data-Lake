# Operator rows

The common operations are registry rows (tags 5184-5205): `Gemm`,
`GemmGrouped`, `Convolve`, `Pool`, `MapUnary`, `MapBinary`, `Select`, `Gated`,
`Normalize`, `Softmax`, `Reduce`, `TopK`, `Scan`, `Rotate`, `Gather`,
`Scatter`, `Convert`, `Fill`, `Attend`, `MapTernary`, `Quantize`, `Compact`.
Each is one intrinsic of `core::polyasm::intrinsics`, generic over a
`Portable` answer whose body is the instruction's fallback.

A row carries the wire fields of `Call1`: one integer register holding the
guest address of a descriptor, and one record, the instruction's portable
body that the compiler emits with the row. A row answers a status word in
`x0` (zero when the operator completes); every analysis reads it as a call
(`transfer::calls`), and its memory column states `Touch::Described`.

`polyasm_format::operator` is the one statement of the descriptor: a head
word (tag, operand count, attribute count), sixteen words per operand
(address, encoding, rank, six extents, six signed element strides, role) and
the row's attribute words, every field a little-endian `u64`, so one
descriptor serves polyasm, polyasm32 and polyasm64. `operator::runs` answers
every byte run a descriptor names.

| Lane                                   | How it answers a row                                                                                                                         |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Interpreter                            | `polytime_core::operator::answer`, the portable bodies compiled for the host                                                                 |
| machine-host (x86-64, AArch64, RISC-V) | host entry `wasm-direct::polytime::operator::<Row>`, answered by `polytime-machine-host` kernels with output bits equal to the portable body |
| machine-polyasm                        | writes the row as the row                                                                                                                    |
| every other machine                    | the `Emitter` default (`operator_fallbacks!`): `Call1` of the record                                                                         |

Lowering: both codegen backends lower an operator intrinsic to a call of
`__polyasm_<name>`; the LLVM lane passes the portable body as the call's last
operand, the Cranelift lane names it after a `.` in the symbol.
`library::instruction` answers the row by the snake-case spelling of its
registry name, and both frontends write the row with that body as its record.

Guests reach the rows through `wasm_direct_core::math`: `instruction::Execute`
answers a `Descriptor<Row, N, A>` with the portable body by default and with
the row's instruction on `target_abi = "polyasm"` (specialisation), and
`math::op` holds one function per framework operator over `op::View`s.
