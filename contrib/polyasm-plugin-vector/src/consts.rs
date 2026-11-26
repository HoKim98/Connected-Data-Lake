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
pub(crate) const EXP: [f32; 5] = [
    104.0,
    ::core::f32::consts::LOG2_E,
    12_582_912.0,
    -0.693_359_4,
    0.000_212_194_44,
];

/// The series of `(e^r - 1 - r) / r^2` the binary32 exponential sums in the
/// order of Horner, those of the binary32 exponential of the math set.
pub(crate) const EXP_SERIES: [f32; 5] = [
    0.001_381_454,
    0.008_368_745,
    0.041_668_39,
    0.166_665_21,
    0.499_999_94,
];
