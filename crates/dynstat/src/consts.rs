//! Every constant this crate defines.

/// Kernel clock used for every per-trial timing record.
pub const CLOCK_ID: &str = "CLOCK_MONOTONIC_RAW";

/// Nanoseconds in one second of a `timespec`.
pub(crate) const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Schema name carried alongside every per-trial timing record.
pub const TRIAL_SCHEMA: &str = "dynstat-trial-v1";
