#![cfg_attr(feature = "std", feature(const_convert))]
#![cfg_attr(feature = "std", feature(const_ops))]
#![cfg_attr(feature = "std", feature(const_trait_impl))]
#![no_std]

#[cfg(feature = "std")]
pub mod bench;
#[cfg(feature = "std")]
pub mod sleep;
