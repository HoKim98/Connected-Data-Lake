//! The compiler side of the interchange language.
//!
//! The Rust compiler's Cranelift lane compiles every crate through the
//! Cranelift it vendors, and this module is where that Cranelift's vocabulary
//! becomes PolyASM's: [`abi`] restates its linkages, calling conventions, ABI
//! parameters and relocations as the executable's, and [`atomic`] closes its
//! atomic instructions into helpers whose bodies are one PolyASM atomic row
//! each. The compiler holds the glue alone and calls these, so the lowering
//! to PolyASM has one owner from the object a crate writes to the image the
//! [`crate::interchange::link`] publishes.

pub mod abi;
pub mod atomic;
