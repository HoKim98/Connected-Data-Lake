//! The traits of the Polytime roles and the PolyASM IR they share.
//!
//! A Frontend reads a source into PolyASM IR and carries PolyASM IR to the
//! target, a Plugin guards and rewrites PolyASM IR, a Backend defines the form
//! the target takes, a Placement picks the Machine of each record, and a
//! Machine is the target. PolyASM is the CISC form of WebAssembly: its own
//! instruction set over virtual registers, where each instruction carries a
//! default body in [`machine::Emitter`] and each machine replaces the bodies
//! it spells with engines of its own. The unit type answers every role as its
//! identity component.

#![no_std]

extern crate alloc;

pub mod backend;
pub mod consts;
pub mod frontend;
pub mod ir;
pub mod machine;
pub mod placement;
pub mod plugin;

pub use ::wasm_direct_core::result::Result;
