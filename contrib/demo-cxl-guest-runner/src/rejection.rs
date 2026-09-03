//! The refusal a run answers when a guest graph is turned away.
//!
//! A refusal is a value, not a message: the harness that reads the runner's
//! output parses two tokens out of it, so both of them are spelled here once
//! and read back by [`AsRef<str>`]. The tokens are lowercase ASCII words
//! joined by underscores, which is what the harness's grammar admits.
//!
//! It lives beside the provider that raises it. Nothing outside this package
//! names these types, so they are the runner's own vocabulary rather than
//! anything the core has to carry.

use core::fmt;

/// Why a guest graph was turned away.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EPipeRejectionReason {
    /// The numeric capability the graph named was never granted, or a
    /// consumer before it had already spent the one grant there was.
    CapabilityNotFound,
}

impl EPipeRejectionReason {
    /// The token the harness parses for this reason.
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

/// Where in the run the refusal was raised.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EPipeRejectionStage {
    /// Resolving the numeric capability a `regionsrc` names, which happens
    /// before anything is mapped.
    CapabilityLookup,
}

impl EPipeRejectionStage {
    /// The token the harness parses for this stage.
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

/// One refusal: the reason it was raised and the stage that raised it.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EPipeRejection {
    reason: EPipeRejectionReason,
    stage: EPipeRejectionStage,
}

impl EPipeRejection {
    /// Builds a refusal out of the reason and the stage that answer it.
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

    /// Where the refusal was raised.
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

#[cfg(test)]
mod tests {
    use super::{EPipeRejection, EPipeRejectionReason, EPipeRejectionStage};

    #[test]
    fn every_token_is_one_the_harness_grammar_admits() {
        for token in [
            EPipeRejectionReason::CapabilityNotFound.as_str(),
            EPipeRejectionStage::CapabilityLookup.as_str(),
        ] {
            assert!(!token.is_empty());
            assert!(
                token.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'_'
                }),
                "{token}",
            );
        }
    }

    #[test]
    fn a_refusal_answers_back_what_it_was_built_from() {
        let rejection = EPipeRejection::new(
            EPipeRejectionReason::CapabilityNotFound,
            EPipeRejectionStage::CapabilityLookup,
        );
        assert_eq!(
            rejection.reason(),
            EPipeRejectionReason::CapabilityNotFound
        );
        assert_eq!(rejection.stage(), EPipeRejectionStage::CapabilityLookup);
        assert_eq!(rejection, rejection);
    }
}
