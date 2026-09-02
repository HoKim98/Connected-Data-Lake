//! The `.poly` artifact, read below every boundary that reads one.
//!
//! A [`crate::backend::Backend`] takes PolyASM and nothing else, so whatever
//! turns an envelope into the program a backend is handed has to sit under
//! that boundary rather than over it. This crate is that: it decodes the
//! container a `.poly` file is, and nothing here chooses an environment,
//! emits an instruction, or decides what a body may do.
//!
//! [`crate::backend::Backend`]: ::polytime_core::backend::Backend

#![no_std]

extern crate alloc;

mod global;
mod consts;
pub mod container;

pub use self::container::{ExecutableContainer, decode};
