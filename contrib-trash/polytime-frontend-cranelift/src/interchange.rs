//! The interchange language: the compiler's relocatable `POBJ` objects and
//! their final link into one PolyASM program.
//!
//! The Rust compiler's Cranelift lane lowers every crate's monomorphized MIR
//! through Cranelift to Pulley bytes, reads the semantic graph and the work
//! lifecycle off the same MIR, and writes one [`::polyasm::object::Object`]
//! per crate. Every step from those objects to a `.poly` image is this
//! module's:
//!
//! - `module`, under the `hosted` feature, is the Cranelift module the compiler
//!   defines each codegen unit into: it compiles every body to Pulley bytes and
//!   lowers the crate into the records one object carries;
//! - [`reframe`] restates each Pulley buffer as framed PolyASM rows;
//! - [`domain`] closes the semantic graphs and their capability reports;
//! - [`work`] closes the lifecycle fragments into the work table;
//! - [`link`] merges every object and writes the image;
//! - [`frontend`] answers the whole as the interchange half of the
//!   [`::polytime_core::frontend::Frontend`] of [`crate::CraneliftFrontend`].
//!
//! The compiler reads MIR and writes objects through `polyasm`, and at final
//! publication it translates them through [`crate::CraneliftFrontend`] in
//! its own process, through the path dependency its stage0 rustc builds.

mod domain;
mod frontend;
mod link;
#[cfg(feature = "hosted")]
pub(crate) mod module;
mod reframe;
mod work;
