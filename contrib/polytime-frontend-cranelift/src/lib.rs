//! The Cranelift frontends of the PolyASM lowering.
//!
//! Both are reached through [`::polytime_core::frontend::Frontend`] and
//! never by name, so the JIT and the runtime carry no dependency on
//! Cranelift.
//!
//! [`interchange`] answers the language the Rust compiler's Cranelift lane
//! writes: one relocatable `POBJ` object per crate, whose Pulley bodies it
//! reframes into PolyASM rows and whose objects it links into one `.poly`
//! image. The compiler links this crate as a library, with `polysrc` off,
//! and runs [`interchange::link::link`] inside its own process at final
//! publication.
//!
//! The `polysrc` feature adds the textual source frontend. A translation of
//! it runs in four stages. [`source`] reads one unit of the textual guest
//! language into records and statements. [`build`] raises those records
//! into Cranelift IR through `cranelift-frontend`'s SSA construction, so a
//! guest local is a `Variable` and never a frame cell, and hands the function
//! to Cranelift's own mid-end, whose alias analysis, value numbering and
//! loop-invariant motion decide what survives. [`lower`] turns what survived
//! into PolyASM instruction records, and [`translate`] encodes them. What the
//! mid-end did is observable without running anything: [`shape`] reports the
//! properties of the emitted PolyASM, and [`scenario`] names the guest bodies
//! the benchmarks and the emission checks translate.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`,
//! and the interchange link states its stops as the messages the compiler
//! reports. Every tuning choice is an option field, with no literal standing
//! in for one.

#![feature(const_trait_impl)]
#![feature(macro_attr)]
#![no_std]

extern crate alloc;
extern crate std;

mod consts;
mod global;

#[cfg(feature = "polysrc")]
pub mod build;
pub mod interchange;
#[cfg(feature = "polysrc")]
pub mod lower;
#[cfg(feature = "polysrc")]
pub mod options;
#[cfg(feature = "polysrc")]
pub mod scenario;
#[cfg(feature = "polysrc")]
pub mod shape;
#[cfg(feature = "polysrc")]
pub mod source;
#[cfg(feature = "polysrc")]
pub mod translate;

pub use ::polytime_core::{Result, frontend::Frontend};

pub use self::interchange::frontend::{
    InterchangeFrontend, InterchangeOptions,
};
#[cfg(feature = "polysrc")]
pub use self::{
    options::Options,
    shape::Shape,
    translate::{CraneliftFrontend, DEFAULT_REGISTERS},
};
