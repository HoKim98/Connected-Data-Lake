//! The telemetry of the machine.

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The media type of the sample (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The route of the telemetry on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/telemetry$";

/// The remote desktop sessions the machine serves in a build that holds the
/// local HTTP owner alone.
pub(super) const SESSIONS: u32 = 0;
