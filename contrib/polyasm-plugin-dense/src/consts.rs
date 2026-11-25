//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "dense";

/// Axes one operand names at most.
pub const RANK: usize = 6;

/// The columns of `y` one pass of the general road of a product sums.
pub(crate) const TILE: usize = 64;

/// The lanes of one vector of the vector set the panel road sums in, each
/// lane one column of `y` and one chain of sums.
pub(crate) const VECTOR: usize = 16;

/// The vectors of the columns of `y` one block of the panel road sums.
pub(crate) const VECTORS: usize = 2;

/// The rows of `b` one panel of the panel road holds, an even count, so a
/// pair of BF16 rows of `b` held along the depth fills two rows of it.
pub(crate) const STEP: usize = 256;

/// The rows of `y` whose sums one panel of the panel road serves before the
/// next rows take it again.
pub(crate) const CHUNK: usize = 128;

/// The rows of `a` one group of the panel road sums over each row of the
/// panel, each row of the group one splat of its element over the lanes.
pub(crate) const GROUP: usize = 6;

/// The rows of `y` from which the dot road sums through its band road.
pub(crate) const BANDED: usize = 8;

/// The rows of `y` whose sums one panel of the band road serves before the
/// next rows take it again.
pub(crate) const BAND: usize = 256;

/// The columns of `y` one panel of the band road holds, four vectors.
pub(crate) const SPAN: usize = 64;

/// The rows of `a` one product of the matrix set on the band road sums.
pub(crate) const BLOCK: usize = 64;

/// The bytes of the four columns of `b` past a tile of one row of the dot
/// road at most that the tile fetches ahead, the next four columns.
pub(crate) const AHEAD: usize = 8 << 10;

/// The sixteen values an E2M1 code names, sign bit last.
pub(crate) const E2M1: [f32; 16] = [
    0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, -0.0, -0.5, -1.0, -1.5, -2.0, -3.0,
    -4.0, -6.0,
];

/// The op codes of a binary element-wise function.
pub mod binary {
    pub const ADD: u64 = 0;
    pub const SUB: u64 = 1;
    pub const MUL: u64 = 2;
    pub const DIV: u64 = 3;
    pub const MAX: u64 = 4;
    pub const MIN: u64 = 5;
    pub const POW: u64 = 6;
    pub const REMAINDER: u64 = 7;
    pub const FLOOR_DIVIDE: u64 = 8;
    pub const ATAN2: u64 = 9;
    pub const EQ: u64 = 10;
    pub const NE: u64 = 11;
    pub const LT: u64 = 12;
    pub const LE: u64 = 13;
    pub const GT: u64 = 14;
    pub const GE: u64 = 15;
    pub const AND: u64 = 16;
    pub const OR: u64 = 17;
    pub const XOR: u64 = 18;
    pub const SHIFT_LEFT: u64 = 19;
    pub const SHIFT_RIGHT: u64 = 20;
}

/// The encoding codes of an operand.
pub mod code {
    pub const F32: u64 = 1;
    pub const F64: u64 = 2;
    pub const BF16: u64 = 3;
    pub const F16: u64 = 4;
    pub const F8E4M3: u64 = 5;
    pub const F8E5M2: u64 = 6;
    pub const I8: u64 = 7;
    pub const U8: u64 = 8;
    pub const I16: u64 = 9;
    pub const I32: u64 = 10;
    pub const I64: u64 = 11;
    pub const BOOL8: u64 = 12;
    pub const E2M1: u64 = 13;
    pub const E8M0: u64 = 14;
    pub const I4: u64 = 15;
    pub const U4: u64 = 16;
    pub const Q4_0: u64 = 17;
    pub const Q8_0: u64 = 18;
}

/// The status words of a product.
pub mod status {
    /// The operator completed.
    pub const DONE: u64 = 0;
    /// The views name a layout the operator reads nothing from.
    pub const MALFORMED: u64 = 1;
    /// The views name an encoding or an operation the operator
    /// answers nothing for.
    pub const UNANSWERED: u64 = 2;
    /// The operand extents disagree.
    pub const SHAPE: u64 = 3;
    /// An index operand names an element outside its table.
    pub const INDEX: u64 = 4;
}
