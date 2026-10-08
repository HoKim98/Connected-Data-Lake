//! The rejection a run answers when a guest graph is turned away.
//!
//! A rejection is a value: the campaign that reads the runner's output parses
//! two tokens out of it, so both of them are spelled here once and read back
//! by [`AsRef<str>`]. The tokens are lowercase ASCII words joined by
//! underscores, which is what the campaign's grammar admits.
//!
//! It lives beside the provider that raises it. This package alone names these
//! types, so they stay the runner's own vocabulary.

use core::fmt;

/// Why a guest graph was turned away.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EPipeRejectionReason {
    /// The numeric capability the graph named sits outside the registry: the
    /// runtime granted it to nobody, or an earlier consumer spent its one
    /// grant.
    CapabilityNotFound,
}

impl EPipeRejectionReason {
    /// The token the campaign parses for this reason.
    #[inline]
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::CapabilityNotFound => "capability_not_found",
        }
    }
}

impl AsRef<str> for EPipeRejectionReason {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for EPipeRejectionReason {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where in the run the rejection was raised.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EPipeRejectionStage {
    /// Resolving the numeric capability a `regionsrc` names, which happens
    /// ahead of every mapping.
    CapabilityLookup,
}

impl EPipeRejectionStage {
    /// The token the campaign parses for this stage.
    #[inline]
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::CapabilityLookup => "capability_lookup",
        }
    }
}

impl AsRef<str> for EPipeRejectionStage {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for EPipeRejectionStage {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One rejection: the reason it was raised and the stage that raised it.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EPipeRejection {
    reason: EPipeRejectionReason,
    stage: EPipeRejectionStage,
}

impl EPipeRejection {
    /// Builds a rejection out of the reason and the stage that answer it.
    #[inline]
    #[must_use]
    pub const fn new(
        reason: EPipeRejectionReason,
        stage: EPipeRejectionStage,
    ) -> Self {
        Self { reason, stage }
    }

    /// Why the graph was turned away.
    #[inline]
    #[must_use]
    pub const fn reason(&self) -> EPipeRejectionReason {
        self.reason
    }

    /// Where the rejection was raised.
    #[inline]
    #[must_use]
    pub const fn stage(&self) -> EPipeRejectionStage {
        self.stage
    }
}

impl fmt::Display for EPipeRejection {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.reason, self.stage)
    }
}
