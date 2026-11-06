//! Every constant of this crate, each price counted in the price of one
//! integer operation on registers.

use ::polytime_core::ir::Families;

/// The price of one instruction ahead of the prices of its families.
pub(crate) const BASE: u64 = 1;

/// The price of each byte one access moves.
pub(crate) const BYTE: u64 = 1;

/// The price of each frame of call depth.
pub(crate) const DEPTH: u64 = 4;

/// The price of entering one record.
pub(crate) const ENTRY: u64 = 8;

/// The price each family adds to an instruction of the family, sixteen
/// standing for the price of one call.
pub(crate) const FAMILIES: [(Families, u64); 10] = [
    (Families::FLOAT, 3),
    (Families::ATOMIC, 32),
    (Families::DIVIDE, 20),
    (Families::HOST, 16),
    (Families::INDIRECT, 16),
    (Families::GROW, 16),
    (Families::MEMORY, 16),
    (Families::ELEMENTARY, 16),
    (Families::ARRAY, 16),
    (Families::MATRIX, 16),
];

/// The price one write adds beside its bytes.
pub(crate) const WRITE: u64 = 2;
