//! The checkpoint this container decodes with.
//!
//! Every tensor of [`Model`] is borrowed: `wasm_direct_core::math::weights`
//! holds `&'a [u8]` and decodes out of it, so the published payload has to
//! stand in this container's own memory for the whole life of the decoder.
//! That is one placement, made once, and this module is where it is made and
//! where the serving record reads it back.
//!
//! [`hold`] takes the borrowed checkpoint and the token pieces beside it,
//! shape-checks them against `crate::config` through
//! [`crate::serving::Serving::open`], and keeps the decoder that survives the
//! check. [`held`] answers that decoder to the record that serves a request,
//! and answers nothing until a placement has been made. A request that
//! arrives before one answers `503` as a value rather than decoding against
//! memory this container does not hold.
//!
//! The container publishes one decoder, not one per request: the placement
//! borrows tens of gigabytes and every request reads the same tensors.

use wasm_direct_core::math::elementary::Portable;

use crate::{
    serving::{Refusal, Serving, Vocabulary},
    Model,
};

/// The decoder this container holds, and nothing before a placement.
static mut HELD: Option<Serving<'static, Portable>> = None;

/// Places the published checkpoint in this container.
///
/// The shapes are read against `crate::config` before the decoder is kept, so
/// a payload that disagrees with the published release is refused here rather
/// than at the first token. A second placement replaces the first.
///
/// # Safety
///
/// One placement at a time, and no request in flight while it is made: the
/// serving record reads the decoder this call writes.
pub unsafe fn hold(
    model: Model<'static>,
    vocabulary: Vocabulary<'static>,
) -> Result<(), Refusal> {
    let serving = Serving::open(Portable, model, vocabulary)?;
    // SAFETY: the caller states that no request is in flight, so nothing
    // holds the reference `held` hands out while this write lands.
    unsafe { *(&raw mut HELD) = Some(serving) };
    Ok(())
}

/// The decoder this container holds, and nothing before a placement.
pub(crate) fn held() -> Option<&'static mut Serving<'static, Portable>> {
    // SAFETY: a record runs to completion on the thread that entered it and
    // this container serves one request at a time, so this is the only live
    // reference to the placement for the length of one exchange.
    unsafe { (&raw mut HELD).as_mut_unchecked().as_mut() }
}

/// Whether this container holds a checkpoint.
#[inline]
pub fn is_held() -> bool {
    held().is_some()
}
