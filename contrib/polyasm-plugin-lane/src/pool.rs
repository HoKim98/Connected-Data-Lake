//! The fold `FOLD` of the windows of planes.

use crate::{Window, consts::Pooling, intrinsics};

/// The fold `FOLD` of the windows of planes.
pub trait Pool<const FOLD: Pooling>: Sized {
    /// Writes into each element of each of the `channels` output planes of
    /// `y` the fold `FOLD` of the window of `window` over the input plane of
    /// `x` at its place.
    fn pool(channels: usize, window: Window, x: &[Self], y: &mut [Self]);
}

#[cfg(not(bootstrap))]
impl<const FOLD: Pooling> Pool<FOLD> for f32 {
    #[inline(always)]
    fn pool(channels: usize, window: Window, x: &[f32], y: &mut [f32]) {
        match FOLD {
            Pooling::Largest => {
                intrinsics::__pool_largest_f32(channels, window, x, y)
            }
            Pooling::Mean => {
                intrinsics::__pool_mean_f32(channels, window, x, y)
            }
            Pooling::MeanPadded => {
                intrinsics::__pool_mean_padded_f32(channels, window, x, y)
            }
        }
    }
}
