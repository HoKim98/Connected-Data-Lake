#![no_std]

extern crate alloc;
// `clap` is a std crate, and the derive it expands names `std` paths.
#[cfg(feature = "clap")]
extern crate std;

pub mod portable;
