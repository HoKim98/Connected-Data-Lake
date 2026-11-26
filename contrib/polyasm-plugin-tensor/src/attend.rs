//! The attention of heads of one element encoding within the tolerance
//! `TOLERANCE`.

use ::polyasm_plugin_lane::Bf16;
use ::polyasm_plugin_math::Tolerance;

use crate::{Attention, intrinsics};

/// The attention of heads of one element encoding within the tolerance
/// `TOLERANCE`.
pub trait Attend<const TOLERANCE: Tolerance> {
    /// The bits of one element.
    type Bits;

    /// Writes into each head of `out` the attention of the head of `q` at
    /// its place over the keys of `k` and the values of `v` it sees under
    /// `attention`, the scores times `scale`, within `TOLERANCE` of the
    /// exact answer.
    fn attend(
        attention: Attention,
        scale: f32,
        q: &[Self::Bits],
        k: &[Self::Bits],
        v: &[Self::Bits],
        out: &mut [Self::Bits],
    );

    /// Adds into the first `head` elements of `totals` the attention of the
    /// head of `q` at `slot` (its query row times `query_heads` plus its head)
    /// over the keys of `k` and the values of `v` it sees under `attention`,
    /// in binary32, within `TOLERANCE` of the exact answer: the head step of
    /// [`Attend::attend`].
    fn attend_head(
        attention: Attention,
        scale: f32,
        slot: usize,
        q: &[Self::Bits],
        k: &[Self::Bits],
        v: &[Self::Bits],
        totals: &mut [f32],
    );

    /// Writes into each head of `out` the attention of [`Attend::attend`]
    /// with each output element its binary32 sum, within `TOLERANCE` of the
    /// exact answer.
    fn attend_wide(
        attention: Attention,
        scale: f32,
        q: &[Self::Bits],
        k: &[Self::Bits],
        v: &[Self::Bits],
        out: &mut [f32],
    );
}

#[cfg(not(bootstrap))]
impl<const TOLERANCE: Tolerance> Attend<TOLERANCE> for Bf16 {
    type Bits = u16;

    #[inline(always)]
    fn attend(
        attention: Attention,
        scale: f32,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        out: &mut [u16],
    ) {
        match TOLERANCE {
            Tolerance::Exact => {
                intrinsics::__attend_bf16_exact(attention, scale, q, k, v, out)
            }
            Tolerance::Micro => intrinsics::__attend_bf16_within_micro(
                attention, scale, q, k, v, out,
            ),
            Tolerance::Milli => intrinsics::__attend_bf16_within_milli(
                attention, scale, q, k, v, out,
            ),
        }
    }

    #[inline(always)]
    fn attend_head(
        attention: Attention,
        scale: f32,
        slot: usize,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        totals: &mut [f32],
    ) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__attend_head_bf16_exact(
                attention, scale, slot, q, k, v, totals,
            ),
            Tolerance::Micro => intrinsics::__attend_head_bf16_within_micro(
                attention, scale, slot, q, k, v, totals,
            ),
            Tolerance::Milli => intrinsics::__attend_head_bf16_within_milli(
                attention, scale, slot, q, k, v, totals,
            ),
        }
    }

    #[inline(always)]
    fn attend_wide(
        attention: Attention,
        scale: f32,
        q: &[u16],
        k: &[u16],
        v: &[u16],
        out: &mut [f32],
    ) {
        match TOLERANCE {
            Tolerance::Exact => intrinsics::__attend_wide_bf16_exact(
                attention, scale, q, k, v, out,
            ),
            Tolerance::Micro => intrinsics::__attend_wide_bf16_within_micro(
                attention, scale, q, k, v, out,
            ),
            Tolerance::Milli => intrinsics::__attend_wide_bf16_within_milli(
                attention, scale, q, k, v, out,
            ),
        }
    }
}
