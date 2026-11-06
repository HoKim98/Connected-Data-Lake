//! The Backend role: the form the target takes.

use crate::{
    Result, ir::Program, machine::Machine, placement::Placement, plugin::Guard,
};

/// One compilation: the program, its guard, the placement of its records and
/// the machines they run on.
pub struct Compile<'a, 'm> {
    pub program: &'a Program,
    pub guard: &'a dyn Guard,
    pub placement: &'a dyn Placement,
    pub machines: &'a mut [&'m mut dyn Machine],
}

/// The Backend role: walks PolyASM IR record by record and directs each record
/// into the machine the placement picks, at the moment its form defines.
pub trait Backend {
    /// The answer of a compilation: an object, a place to enter, or the unit
    /// value of a stepping form.
    type Artifact;

    /// Names the form of the target.
    fn name(&self) -> &str;

    /// Compiles one program over its machines.
    fn compile(&self, compile: Compile<'_, '_>) -> Result<Self::Artifact>;
}

/// The backend that compiles zero records.
impl Backend for () {
    type Artifact = ();

    fn name(&self) -> &str {
        "()"
    }

    fn compile(&self, _compile: Compile<'_, '_>) -> Result<Self::Artifact> {
        Ok(())
    }
}
