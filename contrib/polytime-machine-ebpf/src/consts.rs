//! Every constant of this crate.

use ::polytime_core::ir::{Attributes, Families};

/// The classes of the instructions: the 32-bit operation class writes zero
/// over the upper half of its target, and the 32-bit transfer class compares
/// the lower halves.
pub(crate) const LDX: u8 = 0x01;
pub(crate) const ST: u8 = 0x02;
pub(crate) const STX: u8 = 0x03;
pub(crate) const ALU: u8 = 0x04;
pub(crate) const JMP: u8 = 0x05;
pub(crate) const JMP32: u8 = 0x06;
pub(crate) const ALU64: u8 = 0x07;

/// The opcode of the 64-bit immediate, whose second word holds the upper
/// half.
pub(crate) const LDDW: u8 = 0x18;

/// The flag of the register source; an immediate source holds zero there.
pub(crate) const X: u8 = 0x08;

/// The sizes and the modes of the accesses.
pub(crate) const W: u8 = 0x00;
pub(crate) const H: u8 = 0x08;
pub(crate) const B: u8 = 0x10;
pub(crate) const DW: u8 = 0x18;
pub(crate) const MEM: u8 = 0x60;
pub(crate) const ATOMIC: u8 = 0xc0;

/// The operations of the operation classes and of the atomic mode: `DIV` and
/// `MOD` divide signed under the offset 1, and `MOV` under an offset of 8, 16
/// or 32 extends the sign of that many low bits.
pub(crate) const ADD: u8 = 0x00;
pub(crate) const SUB: u8 = 0x10;
pub(crate) const MUL: u8 = 0x20;
pub(crate) const DIV: u8 = 0x30;
pub(crate) const OR: u8 = 0x40;
pub(crate) const AND: u8 = 0x50;
pub(crate) const LSH: u8 = 0x60;
pub(crate) const RSH: u8 = 0x70;
pub(crate) const NEG: u8 = 0x80;
pub(crate) const MOD: u8 = 0x90;
pub(crate) const XOR: u8 = 0xa0;
pub(crate) const MOV: u8 = 0xb0;
pub(crate) const ARSH: u8 = 0xc0;
pub(crate) const XCHG: u8 = 0xe0;
pub(crate) const CMPXCHG: u8 = 0xf0;

/// The flag of an atomic operation that writes the value it reads into its
/// source, or into `r0` for `CMPXCHG`, each such operation fully ordered.
pub(crate) const FETCH: u8 = 0x01;

/// The operations of the transfer classes.
pub(crate) const JA: u8 = 0x00;
pub(crate) const JEQ: u8 = 0x10;
pub(crate) const JGT: u8 = 0x20;
pub(crate) const JGE: u8 = 0x30;
pub(crate) const JSET: u8 = 0x40;
pub(crate) const JNE: u8 = 0x50;
pub(crate) const JSGT: u8 = 0x60;
pub(crate) const JSGE: u8 = 0x70;
pub(crate) const CALL: u8 = 0x80;
pub(crate) const EXIT: u8 = 0x90;
pub(crate) const JLT: u8 = 0xa0;
pub(crate) const JLE: u8 = 0xb0;
pub(crate) const JSLT: u8 = 0xc0;
pub(crate) const JSLE: u8 = 0xd0;

/// The pseudo sources: a call of a function of the program by the words
/// between them, and the address of a map value by the index of the map in
/// `fd_array` and the offset in the value.
pub(crate) const PSEUDO_CALL: u8 = 1;
pub(crate) const PSEUDO_MAP: u8 = 6;

/// The registers: `r0` answers a call, `r1` carries the exchange area into
/// it, `r6` holds the address of linear memory across calls, and `r10` holds
/// the frame.
pub(crate) const R0: u8 = 0;
pub(crate) const R1: u8 = 1;
pub(crate) const R2: u8 = 2;
pub(crate) const R3: u8 = 3;
pub(crate) const R6: u8 = 6;
pub(crate) const R10: u8 = 10;

/// The frame offset of the slot holding the address of the exchange area,
/// and the slots of eight bytes the 512 bytes of a frame span.
pub(crate) const AREA: i16 = -8;
pub(crate) const SLOTS: u8 = 64;

/// The masks of the sums that count the one bits of a value: alternate bits,
/// pairs, nibbles, and the one bit of each byte.
pub(crate) const COUNT: [u64; 4] = [
    0x5555_5555_5555_5555,
    0x3333_3333_3333_3333,
    0x0f0f_0f0f_0f0f_0f0f,
    0x0101_0101_0101_0101,
];

/// The attributes the kernel asks of every program it loads: accesses inside
/// its maps and loops that end.
pub(crate) const DEMANDS: Attributes =
    Attributes::BOUNDED_MEMORY.union(Attributes::BOUNDED_LOOPS);

/// The families the machine spells beside the integer base: the complex
/// families over integers through the base instructions of their default
/// bodies.
pub(crate) const SPELLS: Families = Families::ATOMIC
    .union(Families::DIVIDE)
    .union(Families::GROW)
    .union(Families::MEMORY)
    .union(Families::ARRAY)
    .union(Families::MATRIX);
