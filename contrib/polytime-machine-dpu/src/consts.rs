//! Every constant of this crate.

use ::polytime_core::ir::{Attributes, Families};

/// The general register `x9`, the first scratch register of an instruction.
pub(crate) const A: u8 = 9;

/// The `BRK` immediate of a call into a record outside the machine.
pub(crate) const ABSENT: u16 = 1;

/// The general register `x10`, the second scratch register of an
/// instruction.
pub(crate) const B: u8 = 10;

/// The bounds a trapping truncation of a 32-bit float lies strictly between,
/// for the integers of 32 bits signed and unsigned and of 64 bits signed and
/// unsigned: the largest float at or below the least integer less one, and
/// the least float above the greatest integer.
pub(crate) const BOUNDS_F32: [[f32; 2]; 4] = [
    [-2_147_483_904.0, 2_147_483_648.0],
    [-1.0, 4_294_967_296.0],
    [-9_223_373_136_366_403_584.0, 9_223_372_036_854_775_808.0],
    [-1.0, 18_446_744_073_709_551_616.0],
];

/// The bounds a trapping truncation of a 64-bit float lies strictly between,
/// in the order of `BOUNDS_F32`.
pub(crate) const BOUNDS_F64: [[f64; 2]; 4] = [
    [-2_147_483_649.0, 2_147_483_648.0],
    [-1.0, 4_294_967_296.0],
    [-9_223_372_036_854_777_856.0, 9_223_372_036_854_775_808.0],
    [-1.0, 18_446_744_073_709_551_616.0],
];

/// The general register `x11`, the third scratch register of an instruction.
pub(crate) const C: u8 = 11;

/// The attributes the machine demands of every record: a body reaches the
/// window with zero bound guards, and holds its core until its loops end.
pub(crate) const DEMANDS: Attributes =
    Attributes::BOUNDED_MEMORY.union(Attributes::BOUNDED_LOOPS);

/// The condition `EQ`: equal.
pub(crate) const EQ: u8 = 0;

/// The general register `x21`, which holds the address of the exchange area.
pub(crate) const EXCHANGE: u8 = 21;

/// The general register `x29`, the frame pointer.
pub(crate) const FP: u8 = 29;

/// The condition `GE`: signed greater or equal, and the greater or equal of
/// an ordered float comparison.
pub(crate) const GE: u8 = 10;

/// The general register `x20`, which holds the address of the globals.
pub(crate) const GLOBALS: u8 = 20;

/// The condition `GT`: signed greater, and the greater of an ordered float
/// comparison.
pub(crate) const GT: u8 = 12;

/// The condition `HI`: unsigned higher.
pub(crate) const HI: u8 = 8;

/// The condition `HS`: unsigned higher or same.
pub(crate) const HS: u8 = 2;

/// The general register `x16`, which holds an offset past the reach of an
/// immediate and the entry a computed call reaches.
pub(crate) const IP0: u8 = 16;

/// The general register `x17`, which holds the offset a computed call reads
/// from its table.
pub(crate) const IP1: u8 = 17;

/// The condition `LE`: signed less or equal, and the less, equal or
/// unordered of a float comparison.
pub(crate) const LE: u8 = 13;

/// The condition `LO`: unsigned lower.
pub(crate) const LO: u8 = 3;

/// The general register `x30`, the link register.
pub(crate) const LR: u8 = 30;

/// The condition `LS`: unsigned lower or same, and the less or equal of an
/// ordered float comparison.
pub(crate) const LS: u8 = 9;

/// The condition `LT`: signed less.
pub(crate) const LT: u8 = 11;

/// The general register `x19`, which holds the base of the window of linear
/// memory.
pub(crate) const MEMORY: u8 = 19;

/// The condition `MI`: negative, and the less of an ordered float
/// comparison.
pub(crate) const MI: u8 = 4;

/// The condition `NE`: unequal.
pub(crate) const NE: u8 = 1;

/// The condition `PL`: positive or zero, and the greater, equal or unordered
/// of a float comparison.
pub(crate) const PL: u8 = 5;

/// The words a conditional branch and `ADR` reach on either side: one MiB.
pub(crate) const REACH: usize = 1 << 18;

/// The bit where the regions of a run start: the image, linear memory, the
/// globals, the exchange area and the stack hold the regions 1 to 5.
pub(crate) const REGION: u32 = 40;

/// The general register 31 as a base: the stack pointer.
pub(crate) const SP: u8 = 31;

/// The families the machine spells beside the integer base: every family
/// apart from `HOST`, since a body reaches the node through its loader alone,
/// and apart from the tables, the passive data segments and the waits.
pub(crate) const SPELLS: Families = Families::all()
    .difference(Families::HOST.union(Families::TABLE))
    .difference(Families::SEGMENT.union(Families::WAIT));

/// The bytes of the stack of one run.
pub(crate) const STACK: usize = 1 << 20;

/// The `BRK` immediate of a trap of the guest.
pub(crate) const TRAP: u16 = 0;

/// The general register 31 as an operand: the zero register.
pub(crate) const ZR: u8 = 31;
