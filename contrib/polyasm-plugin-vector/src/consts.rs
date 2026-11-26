//! Every constant of this crate.

/// The namespace of this extension instruction set.
pub const NAMESPACE: &str = "vector";

/// The count of elements of one block of a short map, which reads every
/// element of the block before it writes the first, so a machine takes the
/// block as one vector.
pub(crate) const BLOCK: usize = 8;

/// The count of elements up to which a map runs in the block from the first
/// element on and the block that ends on the last.
pub(crate) const SHORT: usize = 2 * BLOCK;

/// The shift that carries the bits of one BFloat16 to the high half of its
/// `f32`.
pub(crate) const BRAIN: u32 = 16;

/// The sign bit of one `f32`.
pub(crate) const SIGN: u32 = 1 << 31;

/// The bound of the argument of the binary32 exponential, `log2(e)`, the
/// constant `1.5 · 2^23` that rounds a binary32 to its nearest whole, and the
/// high and low parts of `-ln 2`.
pub const EXP: [f32; 5] = [
    104.0,
    ::core::f32::consts::LOG2_E,
    12_582_912.0,
    -0.693_359_4,
    0.000_212_194_44,
];

/// The BF16 bits of the value of each E2M1 code: `±{0, 0.5, 1, 1.5, 2, 3, 4,
/// 6}`, the sign in the high bit of the code.
pub const E2M1_BF16: [u16; 16] = [
    0x0000, 0x3f00, 0x3f80, 0x3fc0, 0x4000, 0x4040, 0x4080, 0x40c0, 0x8000,
    0xbf00, 0xbf80, 0xbfc0, 0xc000, 0xc040, 0xc080, 0xc0c0,
];

/// The series of `(e^r - 1 - r) / r^2` the binary32 exponential sums in the
/// order of Horner, those of the binary32 exponential of the math set.
pub const EXP_SERIES: [f32; 5] = [
    0.001_381_454,
    0.008_368_745,
    0.041_668_39,
    0.166_665_21,
    0.499_999_94,
];
