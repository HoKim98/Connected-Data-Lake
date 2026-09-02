//! What a lowering asks of a code generator, and what a guest asks of a host.
//!
//! Both boundaries live here because both are named by crates that must not
//! name an implementation: the JIT and the runtime reach a code generator
//! through [`Backend`] and a machine through [`Machine`], so which generator
//! an image is built with, and which machine it runs on, are dependency
//! choices rather than source ones.

use ::alloc::vec::Vec;

use crate::error::Result;

/// A code generator the PolyASM lowering can emit through.
pub trait Backend {
    /// The image one compilation answers with.
    type Object;

    /// Names the target this generator emits for.
    fn triple(&self) -> &str;

    /// Compiles every record a decoded program names into one object.
    fn compile(&self, program: &[u8]) -> Result<Self::Object>;
}

/// A machine a compiled guest runs on.
///
/// The runtime is assembled from one module per concern and they meet only
/// here, so a module names the machine rather than its neighbours.
pub trait Machine {
    /// Answers the linear memory the guest addresses.
    fn linear(&mut self) -> &mut [u8];

    /// Answers the guest register file.
    fn registers(&mut self) -> &mut [u64];

    /// Enters one record and answers the status it returned.
    fn enter(&mut self, record: u32) -> Result<u32>;

    /// Answers the host call one guest syscall names.
    fn call(&mut self, ordinal: u32, arguments: &[u64]) -> Result<Vec<u64>>;
}
