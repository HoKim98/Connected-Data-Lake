//! The linked image every stage after a frontend walks.
//!
//! Transplanted from `polytime-portable`, which left the workspace. The
//! linker and the instruction decoder are the two steps between a container
//! and a record table a walk can index: a transfer's target is a relocation
//! until [`link`] resolves it, and a relocated body is bytes until [`decode`]
//! turns it into steps. Every stage that reads a `.poly` needs both, so they
//! live in the crate every stage already depends on rather than in one beside
//! it.
//!
//! [`container`] is the envelope and the section table, the two steps
//! immediately before the linker, transplanted from `polytime-artifact` for
//! the same reason: a stage that reads a `.poly` needs all four in order.
//!
//! [`abi`] comes with them because the decoder reads the register ceilings it
//! declares, and [`error`] because both answer a failure that names the
//! record and the program counter it happened at. That error is not
//! `wasm-direct-core`'s and is kept as it is found: narrowing it here would
//! throw away the two numbers a refusal is read by, and widening
//! `wasm-direct-core`'s to carry them is a decision for whoever owns that
//! type.
//!
//! [`site`] binds those two numbers into one value. Every machine passes the
//! place it is executing for down through its memory and host-call paths, and
//! two loose `u32`s of the same type accept a swapped argument list without
//! complaint.

pub mod abi;
pub mod container;
pub mod decode;
pub mod error;
pub mod link;
pub mod site;
