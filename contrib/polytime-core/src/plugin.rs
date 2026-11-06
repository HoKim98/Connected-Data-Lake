//! The Plugin role: machine-neutral guards and rewrites of PolyASM IR.

use crate::{
    Result,
    ir::{Access, Attributes, Instruction, Program},
    machine::Capabilities,
};

/// One question a backend asks a guard while it lowers a record.
#[derive(Copy, Clone, Debug)]
pub enum Asked<'a> {
    /// Admits a record into lowering.
    Record(u32),
    /// Admits one instruction.
    Instruction(&'a Instruction),
    /// Admits a read with zero bound guards.
    Read(&'a Access),
    /// Admits a write with zero bound guards.
    Write(&'a Access),
    /// Admits a division with zero divisor guards.
    Division,
    /// Admits a call at a depth.
    Depth(u32),
    /// Admits one more step of a run past the steps it took.
    Steps(u64),
}

/// The guard half of the Plugin role, which answers the questions of a
/// backend.
pub trait Guard {
    /// Visits the name of this guard and of every guard it chains.
    fn names(&self, _visit: &mut dyn FnMut(&str)) {}

    /// Answers `true` where the backend proceeds as asked, and `false` where
    /// it adds a guard of its own or stops.
    fn admit(&self, _asked: Asked<'_>) -> bool {
        true
    }

    /// Answers the attributes this guard establishes of `record`.
    fn establish(&self, _record: u32) -> Attributes {
        Attributes::empty()
    }

    /// Closes the lowering of `record`.
    fn settle(&self, _record: u32) -> Result<()> {
        Ok(())
    }
}

/// The Plugin role: the guard half and the rewrite of PolyASM IR in place.
pub trait Plugin: Guard {
    /// Rewrites `program` with the capabilities of the machines in view.
    fn transform(
        &self,
        _program: &mut Program,
        _offers: &[Capabilities],
    ) -> Result<()> {
        Ok(())
    }
}

/// The guard that admits every question.
impl Guard for () {}

/// The plugin that keeps every program as it stands.
impl Plugin for () {}

/// Two guards in a chain: every question reaches both, and the attributes of
/// both join.
impl<A: Guard, B: Guard> Guard for (A, B) {
    fn names(&self, visit: &mut dyn FnMut(&str)) {
        self.0.names(visit);
        self.1.names(visit);
    }

    fn admit(&self, asked: Asked<'_>) -> bool {
        self.0.admit(asked) && self.1.admit(asked)
    }

    fn establish(&self, record: u32) -> Attributes {
        self.0.establish(record) | self.1.establish(record)
    }

    fn settle(&self, record: u32) -> Result<()> {
        self.0.settle(record)?;
        self.1.settle(record)
    }
}

/// Two plugins in a chain, rewriting in order.
impl<A: Plugin, B: Plugin> Plugin for (A, B) {
    fn transform(
        &self,
        program: &mut Program,
        offers: &[Capabilities],
    ) -> Result<()> {
        self.0.transform(program, offers)?;
        self.1.transform(program, offers)
    }
}
