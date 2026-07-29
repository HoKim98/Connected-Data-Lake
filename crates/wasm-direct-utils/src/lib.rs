#![feature(const_ops)]
#![feature(const_trait_impl)]
#![no_std]

#[cfg(feature = "std")]
pub mod bench;
#[cfg(feature = "std")]
pub mod sleep;
