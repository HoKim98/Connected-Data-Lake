//! The Placement role: the machine each record runs on.

use crate::{
    ir::{Attributes, Program},
    machine::Capabilities,
};

/// The Placement role: picks the machine of each record.
pub trait Placement {
    /// Names the policy.
    fn name(&self) -> &str;

    /// Answers the index into `offers` of the machine that runs `record`,
    /// which holds the `established` attributes, or `None` for the stepping
    /// form.
    fn machine_for(
        &self,
        program: &Program,
        record: u32,
        established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize>;
}

/// The placement that keeps every record on the first machine.
impl Placement for () {
    fn name(&self) -> &str {
        "()"
    }

    fn machine_for(
        &self,
        _program: &Program,
        _record: u32,
        _established: Attributes,
        offers: &[Capabilities],
    ) -> Option<usize> {
        (!offers.is_empty()).then_some(0)
    }
}
