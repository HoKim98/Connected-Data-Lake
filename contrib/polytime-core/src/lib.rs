//! The traits of the Polytime roles and the PolyASM IR they share.
//!
//! A Frontend reads a source into PolyASM IR and carries PolyASM IR to the
//! target, a Plugin guards and rewrites PolyASM IR, a Backend defines the form
//! the target takes, a Placement picks the Machine of each record, and a
//! Machine is the target. PolyASM is the CISC form of WebAssembly: its core
//! instruction set is the instruction set of WebAssembly over virtual
//! registers, which each machine spells through [`machine::Emitter`], and each
//! extension instruction set is a group of `extern "polyasm" fn` a guest
//! defines, whose record carries its [`ir::Extension`] beside its fallback
//! body. A machine spells each extension function it accelerates with an
//! engine of its own and every other one through its fallback body. The unit
//! type answers every role as its identity component.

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
