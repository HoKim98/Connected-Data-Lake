extern crate alloc;

mod instruction;
mod names;
mod orchestration;
#[cfg(test)]
mod tests;
mod validation;
mod value;

use alloc::string::String;

use crate::{error::Result, graph::Module};

use super::canonicalize_aot;

use self::{
    names::RegisterNames,
    orchestration::emit_structural,
    validation::{CanonicalModule, emit_exact},
};

/// Reverse Rust emission mode.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RustEmitMode {
    /// Returns the byte-exact embedded Rust source from a debug profile.
    ExactDebug,
    /// Reconstructs deterministic, structural Rust from executable data.
    Structural,
}

/// Emits exact-debug or structural no-std Rust source.
#[derive(Copy, Clone, Debug, Default)]
pub struct RustEmitter;

impl RustEmitter {
    /// Emits Rust source in the requested reverse-compilation mode.
    pub fn emit(&self, module: &Module, mode: RustEmitMode) -> Result<String> {
        match mode {
            RustEmitMode::ExactDebug => emit_exact(module),
            RustEmitMode::Structural => {
                let names = RegisterNames::recover(module);
                let canonical = CanonicalModule::new(module)?;
                emit_structural(canonical.module(), &names)
            }
        }
    }
}
