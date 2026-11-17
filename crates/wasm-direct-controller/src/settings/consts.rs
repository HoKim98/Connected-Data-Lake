//! The bounds of the settings file of the controller.

/// The bytes the settings file holds at most: 4 KiB.
pub(super) const LIMIT: usize = 4_096;

/// The log files that stand at once by default.
pub(super) const LOG_FILES: usize = 5;
