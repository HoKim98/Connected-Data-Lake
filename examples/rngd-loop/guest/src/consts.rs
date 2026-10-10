//! Every constant this crate defines.

/// The BF16 bits of the generated weights' smallest magnitude.
pub(crate) const BASE_WEIGHT: u16 = 0x3d80;

/// The BF16 bits of the large positive term of a reduction row.
pub(crate) const LARGE: u16 = 0x4b80;

/// The BF16 bits of the large negative term of a reduction row.
pub(crate) const NEGATIVE_LARGE: u16 = 0xcb80;

/// The BF16 bits of one.
pub(crate) const ONE: u16 = 0x3f80;

/// Columns of the four non-zero terms in each row of the reduction windows:
/// the large term, a one, the cancelling large term and another one.
pub(crate) const REDUCTION_PLACEMENTS: [[usize; 4]; 16] = [
    [0, 1, 2, 3],
    [0, 2, 1, 3],
    [0, 1, 8, 9],
    [0, 8, 1, 9],
    [0, 4, 8, 12],
    [0, 8, 4, 12],
    [7, 8, 14, 15],
    [7, 14, 8, 15],
    [0, 1, 14, 15],
    [0, 14, 1, 15],
    [1, 2, 3, 4],
    [1, 3, 2, 4],
    [3, 4, 11, 12],
    [3, 11, 4, 12],
    [4, 5, 6, 7],
    [4, 6, 5, 7],
];

/// The BF16 sign bit.
pub(crate) const SIGN: u16 = 0x8000;
