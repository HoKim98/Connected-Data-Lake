//! Bindings to `fio` and its engine interface.

#![cfg_attr(feature = "ioengine", feature(const_default, const_trait_impl))]
#![no_std]

/// The items `bindgen` writes out of `fio`'s headers.
#[allow(
    clippy::as_conversions,
    clippy::missing_safety_doc,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unsafe_op_in_unsafe_fn,
    reason = "`bindgen` writes these items in the C headers' own names and \
              casts"
)]
mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

// The `ioengine` half of the bindings: `build.rs` allowlists `ioengine_ops`
// and pulls `src/shim-ioengine.h` only under this feature, so every item that
// names one of those types is gated the same way.
#[cfg(feature = "ioengine")]
pub use self::bindings::*;

#[cfg(feature = "ioengine")]
macro_rules! derive_default_zeroed {
    ( $ty:ty ) => {
        /// An all-zero value, the way `fio`'s C engines start one.
        const impl Default for $ty {
            fn default() -> Self {
                let s = ::core::mem::MaybeUninit::<Self>::zeroed();
                // SAFETY: every field of this C struct takes all-zero bits.
                unsafe { s.assume_init() }
            }
        }
    };
}

#[cfg(feature = "ioengine")]
derive_default_zeroed!(fio_option);
#[cfg(feature = "ioengine")]
derive_default_zeroed!(flist_head);
#[cfg(feature = "ioengine")]
derive_default_zeroed!(ioengine_ops);
