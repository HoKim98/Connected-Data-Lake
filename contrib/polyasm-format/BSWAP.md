# Byte reversal

`Bswap16`, `Bswap32` and `Bswap64` are independent integer instructions.
Each reads `from` before writing `into`; the two register names may be equal.
Each instruction reverses the bytes inside its declared width and defines
every bit of the destination. Bits above a narrow result are zero.

| Instruction | Wire tag | Read width | Destination |
| --- | --- | --- | --- |
| `Bswap16` | 5153 (`0x1421`) | Low 16 bits | Reversed two bytes, zero extended to 64 bits |
| `Bswap32` | 4321 (`0x10e1`) | Low 32 bits | Reversed four bytes, zero extended to 64 bits |
| `Bswap64` | 4322 (`0x10e2`) | All 64 bits | Reversed eight bytes |

For `Bswap16`, the destination is
`((source & 0xff) << 8) | ((source >> 8) & 0xff)`.
Source bits 16 through 63 are ignored. For example,
`0xffff_ffff_ffff_0008` becomes `0x0000_0000_0000_0800`.
This is a value operation: it reads no guest or packet memory, changes no
frame or private slot, performs no transfer, and cannot trap.

The existing `TwoRegisters` schema names two integer registers, `into` then
`from`. Each register is one checked wire byte. The instruction's nominal
advance is four bytes: a two-byte little-endian tag and two operand bytes.
The executable container wraps that instruction in its existing ten-byte
frame header, followed by the two operand bytes. No immediate, width selector
or byte-order selector is carried.

`operands::Bswap16` contains `into: Banked<IntegerFile>` and
`from: Banked<IntegerFile>`. Its enum variant is `OpCode::Bswap16`.
The only emission entry is `Emitter::emit(&opcode)`; the default trait
dispatcher reaches the required `#[inline] emit_Bswap16` implementation.

`width(Bswap16)` is `Some(Width::Sixteen)`. Its seating promise is the same
unsigned 16-bit seating as `Zext16`, but a byte reversal is not an extension
or an idle move. It requires the ordinary integer register capability and
introduces no optional feature or change to `Plugin` and `Guard`.

Frontends select the instruction from a 16-bit byte-swap intrinsic. Each
backend and machine implements this opcode's fixed semantics directly;
machine instruction sequences belong in that machine's `emit_Bswap16`.
