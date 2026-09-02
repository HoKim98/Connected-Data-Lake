#![no_std]

extern crate alloc;
// `clap` is a std crate, and the derive it expands names `std` paths.
#[cfg(feature = "clap")]
extern crate std;

mod consts;
mod global;

pub mod portable;
