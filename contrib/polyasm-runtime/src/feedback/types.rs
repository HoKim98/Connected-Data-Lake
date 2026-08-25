use alloc::vec::Vec;

use polyasm_compiler::RuntimeFeedbackError as CompilerFeedbackError;

use crate::error::{Error, ErrorKind};

/// A bounded telemetry, graph-planning, or plan-commit failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdaptiveError<E> {
    Planner(::polyasm_compiler::Error),
    Runtime(Error),
    Telemetry(CompilerFeedbackError<E>),
}

/// One atomically committed JIT-like graph replanning decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdaptiveUpdate {
    pub(super) affected_functions: Vec<u32>,
    pub(super) invalidated_regions: usize,
    pub(super) newest_sequence: u64,
}

impl AdaptiveUpdate {
    /// Returns function indices replanned in this epoch.
    #[inline]
    pub fn affected_functions(&self) -> &[u32] {
        &self.affected_functions
    }

    /// Returns regions whose selected plan changed in this replacement.
    #[inline]
    pub const fn invalidated_regions(&self) -> usize {
        self.invalidated_regions
    }

    /// Returns the greatest relevant observation sequence in this epoch.
    #[inline]
    pub const fn newest_sequence(&self) -> u64 {
        self.newest_sequence
    }
}

#[inline]
pub(super) const fn invalid_feedback() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}
