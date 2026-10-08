//! The interchange language: the compiler's relocatable `POBJ` objects and
//! their final link into one PolyASM program.
//!
//! The Rust compiler's Cranelift lane lowers every crate's monomorphized MIR
//! through Cranelift to Pulley bytes, reads the semantic graph and the work
//! lifecycle off the same MIR, and writes one [`::polyasm::object::Object`]
//! per crate. Every step from those objects to a `.poly` image is this
//! module's:
//!
//! - [`reframe`] restates each Pulley buffer as framed PolyASM rows;
//! - [`domain`] closes the semantic graphs and their capability reports;
//! - [`work`] closes the lifecycle fragments into the work table;
//! - [`link`] merges every object and writes the image;
//! - [`frontend`] answers the whole as a
//!   [`::polytime_core::frontend::Frontend`].
//!
//! The compiler reads MIR and writes objects through `polyasm`, and at final
//! publication it calls [`link::link`] in its own process, through the path
//! dependency its stage0 rustc builds.

pub mod domain;
pub mod frontend;
pub mod link;
pub mod reframe;
pub mod work;
