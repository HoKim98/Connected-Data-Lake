//! The Frontend role: a source read into PolyASM IR, and PolyASM IR carried
//! to the target.

use crate::{
    Result,
    backend::{Backend, Compile},
    ir::Program,
};

/// The Frontend role, a source and a target at once.
pub trait Frontend {
    /// Names the language this frontend reads.
    fn language(&self) -> &str;

    /// Reads one source unit into PolyASM IR.
    fn translate(&self, source: &[u8]) -> Result<Program>;

    /// Carries PolyASM IR to the target in the form `backend` defines, on the
    /// machines `compile` lends; the default directs every record into the
    /// emission of its machine.
    fn target<B: Backend + ?Sized>(
        &self,
        backend: &B,
        compile: Compile<'_, '_>,
    ) -> Result<B::Artifact> {
        backend.compile(compile)
    }
}

/// The frontend that reads zero languages into the program of zero records.
impl Frontend for () {
    fn language(&self) -> &str {
        ""
    }

    fn translate(&self, _source: &[u8]) -> Result<Program> {
        Ok(Program::default())
    }
}
