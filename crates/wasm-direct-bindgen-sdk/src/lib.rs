#![feature(const_convert)]
#![feature(const_trait_impl)]
#![cfg_attr(feature = "std", feature(io_error_more))]
#![cfg_attr(feature = "std", feature(raw_os_error_ty))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub extern crate wit_bindgen;

pub mod bindings;
mod error;
mod file;
mod proto;

pub mod prelude {
    use crate::bindings::core::error::Error;

    pub type Result<T, E = Error> = ::core::result::Result<T, E>;
}
