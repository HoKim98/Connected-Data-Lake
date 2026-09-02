//! Cranelift source frontend for the PolyASM lowering.
//!
//! It is reached through [`::polytime_core::frontend::Frontend`] and never by
//! name, so the JIT and the runtime carry no dependency on Cranelift.
//!
//! A translation runs in four stages. [`source`] reads one unit of the
//! textual guest language into records and statements. [`build`] raises those
//! records into Cranelift IR through `cranelift-frontend`'s SSA construction,
//! so a guest local is a `Variable` and never a frame cell. [`build`] then
//! hands the function to Cranelift's own mid-end, whose alias analysis,
//! value numbering and loop-invariant motion decide what survives. [`lower`]
//! turns what survived into PolyASM instruction records, and [`translate`]
//! encodes them into the caller's buffer.
//!
//! What the mid-end did is observable without running anything: [`shape`]
//! reports the properties of the emitted PolyASM, so a test can insist that a
//! frame is never taken, that a repeat stayed a loop, that a call stayed
//! direct and that a forwarded load is never emitted.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Nothing here prints, and every tuning choice is an [`Options`] field,
//! with no literal standing in for one.

#![feature(const_trait_impl)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod global;

pub mod build;
pub mod lower;
pub mod options;
pub mod shape;
pub mod source;
pub mod translate;

pub use ::polytime_core::{Result, frontend::Frontend};

pub use self::{
    options::Options,
    shape::Shape,
    translate::{CraneliftFrontend, DEFAULT_REGISTERS},
};
