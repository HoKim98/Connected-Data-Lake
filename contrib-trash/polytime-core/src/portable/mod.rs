//! The linked image every stage after a frontend walks.
//!
//! The linker and the instruction decoder are the two steps between a container
//! and a record table a walk indexes: a transfer's target is a relocation
//! until [`link`] resolves it, and a relocated body is bytes until [`decode`]
//! turns it into steps. Every stage that reads a `.poly` needs both, so they
//! live in the crate every stage depends on.
//!
//! [`container`] is the envelope and the section table, the two steps
//! immediately before the linker, for the same reason: a stage that reads a
//! `.poly` needs all four in order.
//!
//! [`abi`] comes with them because the decoder reads the register ceilings it
//! declares, and [`error`] because both answer a failure that names the
//! record and the program counter it happened at. That error is this
//! module's own and keeps both numbers a stop is read by, and
//! `wasm-direct-core`'s error type stays as its owner defines it.
//!
//! [`site`] binds those two numbers into one value. Every machine passes the
//! place it is executing for down through its memory and host-call paths, and
//! one [`site::Site`] keeps the two `u32`s in their order across every
//! argument list.

pub mod abi;
pub mod container;
pub mod decode;
pub mod error;
pub mod link;
pub mod site;
