//! Stable, process-local diagnostics for ePipe admission rejections.
//!
//! [`crate::error::Error`] intentionally remains a compact error-kind value.
//! Experiments that must distinguish two rejection sites with the same kind can
//! consume this recorder in the embedding host.  Recording happens at the
//! actual rejecting branch; guest code cannot supply or forge these values.

#[cfg(feature = "std")]
use core::cell::Cell;

/// Stable reason and stage identifiers for fail-closed ePipe admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EPipeRejection {
    BackingMapRejected,
    BuilderNotInstalled,
    CapabilityNotFound,
    CommandBytesExceedPolicy,
    ExtentExceedsGrant,
    MalformedCommand,
    ParsedNodesExceedPolicy,
    QueueEntriesExceedPolicy,
    ReferenceUnsupported,
    RelativeExtentOverflow,
    WaitExceedsGrant,
    ZeroExtent,
}

impl EPipeRejection {
    /// Machine-readable reason token. These values are part of the experiment
    /// evidence schema and must not be replaced with free-form prose.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::BackingMapRejected => "backing_map_rejected",
            Self::BuilderNotInstalled => "builder_not_installed",
            Self::CapabilityNotFound => "capability_not_found",
            Self::CommandBytesExceedPolicy => "command_bytes_exceed_policy",
            Self::ExtentExceedsGrant => "extent_exceeds_grant",
            Self::MalformedCommand => "malformed_command",
            Self::ParsedNodesExceedPolicy => "parsed_nodes_exceed_policy",
            Self::QueueEntriesExceedPolicy => "queue_entries_exceed_policy",
            Self::ReferenceUnsupported => "reference_unsupported",
            Self::RelativeExtentOverflow => "relative_extent_overflow",
            Self::WaitExceedsGrant => "wait_exceeds_grant",
            Self::ZeroExtent => "zero_extent",
        }
    }

    /// Machine-readable subsystem that performed the rejection.
    pub const fn stage(self) -> &'static str {
        match self {
            Self::BackingMapRejected => "backing_map",
            Self::BuilderNotInstalled | Self::ReferenceUnsupported => {
                "graph_builder"
            }
            Self::CapabilityNotFound => "capability_lookup",
            Self::CommandBytesExceedPolicy
            | Self::ParsedNodesExceedPolicy
            | Self::QueueEntriesExceedPolicy => "resource_admission",
            Self::ExtentExceedsGrant
            | Self::RelativeExtentOverflow
            | Self::ZeroExtent => "capability_window",
            Self::MalformedCommand => "command_parser",
            Self::WaitExceedsGrant => "capability_policy",
        }
    }
}

#[cfg(feature = "std")]
::std::thread_local! {
    static LAST_REJECTION: Cell<Option<EPipeRejection>> = const { Cell::new(None) };
}

/// Clears the recorder before one isolated invocation.
#[inline]
pub fn clear_epipe_rejection() {
    #[cfg(feature = "std")]
    LAST_REJECTION.set(None);
}

/// Records the first actual rejection site for the current invocation.
///
/// First-writer-wins prevents cleanup or error conversion from replacing the
/// causal admission decision.
#[inline]
pub fn record_epipe_rejection(rejection: EPipeRejection) {
    #[cfg(feature = "std")]
    LAST_REJECTION.with(|current| {
        if current.get().is_none() {
            current.set(Some(rejection));
        }
    });

    #[cfg(not(feature = "std"))]
    let _ = rejection;
}

/// Removes and returns the causal rejection recorded by the host interpreter.
#[inline]
pub fn take_epipe_rejection() -> Option<EPipeRejection> {
    #[cfg(feature = "std")]
    {
        LAST_REJECTION.take()
    }

    #[cfg(not(feature = "std"))]
    None
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn recorder_is_first_writer_wins_and_consuming() {
        clear_epipe_rejection();
        record_epipe_rejection(EPipeRejection::MalformedCommand);
        record_epipe_rejection(EPipeRejection::BuilderNotInstalled);
        assert_eq!(
            take_epipe_rejection(),
            Some(EPipeRejection::MalformedCommand)
        );
        assert_eq!(take_epipe_rejection(), None);
    }
}
