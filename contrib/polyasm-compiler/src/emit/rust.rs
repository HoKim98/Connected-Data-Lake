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

use crate::emit::canonicalize_aot;

use self::{
    names::RegisterNames,
    orchestration::emit_structural,
    validation::{CanonicalModule, validate_typed_debug},
};

/// Reverse Rust emission mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RustEmitMode {
    /// Structurally reconstructs Rust with verified compiler debug bindings.
    ExactDebug,
    /// Reconstructs deterministic, structural Rust from executable data.
    Structural,
}

/// Emits source-independent structural no-std Rust.
#[derive(Copy, Clone, Debug, Default)]
pub struct RustEmitter;

impl RustEmitter {
    /// Emits Rust source in the requested reverse-compilation mode.
    pub fn emit(&self, module: &Module, mode: RustEmitMode) -> Result<String> {
        validate_typed_debug(module, matches!(mode, RustEmitMode::ExactDebug))?;
        let names = RegisterNames::recover(module);
        let canonical = CanonicalModule::new(module)?;
        emit_structural(canonical.module(), &names)
    }
}
