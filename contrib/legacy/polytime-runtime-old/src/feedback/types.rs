use alloc::vec::Vec;

use polytime_compiler::RuntimeFeedbackError as CompilerFeedbackError;

use crate::error::{Error, ErrorKind};

/// A bounded telemetry, graph-planning, or plan-commit failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdaptiveError<E> {
    /// The planner refused to produce a plan. Distinguished from the other two
    /// because it means the current plan stands and the artifact is still
    /// runnable.
    Planner(::polytime_compiler::Error),
    /// The runtime refused the epoch before planning -- a stale plan epoch, a
    /// different module, or a geometry that does not match. Kept separate so a
    /// caller can retry with a fresh snapshot rather than concluding the
    /// planner cannot help.
    Runtime(Error),
    /// The telemetry source itself failed. Generic over the source's own error
    /// type so that a source with no failure mode instantiates it at
    /// `Infallible` and pays nothing for a variant it can never produce.
    Telemetry(CompilerFeedbackError<E>),
}

/// One atomically committed JIT-like graph replanning decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveUpdate {
    /// Which functions were replanned, as ordinals into the module.
    pub(crate) affected_functions: Vec<u32>,
    /// How many compiled regions the replacement invalidated, which is the
    /// cost of the decision rather than a description of it.
    pub(crate) invalidated_regions: usize,
    /// The highest observation sequence folded into this epoch, so the next
    /// snapshot can be checked for overlap with this one.
    pub(crate) newest_sequence: u64,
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

/// The single refusal for a snapshot that does not belong to the running
/// artifact.
///
/// Reported with `u32::MAX` coordinates because the mismatch is about the
/// epoch as a whole and there is no instruction to name. Spelled once so that a
/// stale epoch, a foreign module, and a mismatched geometry are
/// indistinguishable to the caller -- all three mean the same thing, resample
/// and try again.
#[inline]
pub(super) const fn invalid_feedback() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}
