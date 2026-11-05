# Byte reversal

`Bswap16`, `Bswap32` and `Bswap64` are independent integer instructions.
Each reads `from` before writing `into`, so the two register names are free
to be equal. Each instruction reverses the bytes inside its declared width and
defines every bit of the destination, with zeroes above a narrow result.

| Instruction | Wire tag        | Read width  | Destination                                   |
| ----------- | --------------- | ----------- | --------------------------------------------- |
| `Bswap16`   | 5153 (`0x1421`) | Low 16 bits | Reversed two bytes, zero extended to 64 bits  |
| `Bswap32`   | 4321 (`0x10e1`) | Low 32 bits | Reversed four bytes, zero extended to 64 bits |
| `Bswap64`   | 4322 (`0x10e2`) | All 64 bits | Reversed eight bytes                          |

For `Bswap16`, the destination is
`((source & 0xff) << 8) | ((source >> 8) & 0xff)`, read from source bits 0
through 15: `0xffff_ffff_ffff_0008` becomes `0x0000_0000_0000_0800`. The row
is a value operation on registers alone and always completes.

The `TwoRegisters` schema names two integer registers, `into` then `from`,
each one checked wire byte. The instruction's nominal advance is four bytes:
a two-byte little-endian tag and two operand bytes. The executable container
wraps it in the ten-byte frame header, followed by the two operand bytes.

`operands::Bswap16` holds `into: Banked<IntegerFile>` and
`from: Banked<IntegerFile>`, and its variant is `OpCode::Bswap16`. Emission
goes through `Emitter::emit(&opcode)`, whose default dispatcher reaches the
required `#[inline] emit_Bswap16` implementation.

`width(Bswap16)` is `Some(Width::Sixteen)`. Its seating is the unsigned
16-bit seating `Zext16` has, and the row belongs to the byte-reversal family
alone. It uses the ordinary integer register capability and the standard
`Plugin` and `Guard` chain.

Frontends select the instruction from a 16-bit byte-swap intrinsic. Each
backend and machine implements the opcode's fixed semantics directly, in that
machine's `emit_Bswap16`.
