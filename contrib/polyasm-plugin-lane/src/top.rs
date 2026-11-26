//! The first `k` elements of rows in the order `ORDER`.

use crate::{consts::Order, intrinsics};

/// The first `k` elements of rows in the order `ORDER`.
pub trait Top<const ORDER: Order>: Sized {
    /// Writes into the `k` elements of each row of `values` the `k` elements
    /// of the row of `columns` elements of `x` at its place that rank first
    /// in the order `ORDER`, in rank order, and into the row of `positions`
    /// their columns, the first column first among equal elements.
    fn top(
        k: usize,
        columns: usize,
        x: &[Self],
        values: &mut [Self],
        positions: &mut [u32],
    );
}

#[cfg(not(bootstrap))]
impl<const ORDER: Order> Top<ORDER> for f32 {
    #[inline(always)]
    fn top(
        k: usize,
        columns: usize,
        x: &[f32],
        values: &mut [f32],
        positions: &mut [u32],
    ) {
        match ORDER {
            Order::Largest => {
                intrinsics::__top_largest_f32(k, columns, x, values, positions)
            }
            Order::Smallest => {
                intrinsics::__top_smallest_f32(k, columns, x, values, positions)
            }
        }
    }
}
