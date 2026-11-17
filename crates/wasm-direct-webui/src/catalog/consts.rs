//! The names of the answers of the release catalog.

/// The header that opens an answer to the pages of every origin (Fetch
/// Standard clause 3.2.3).
pub(super) const ACCESS_CONTROL_ALLOW_ORIGIN: &str =
    "access-control-allow-origin";

/// The value of `ACCESS_CONTROL_ALLOW_ORIGIN` that names every origin.
pub(super) const ANY: &str = "*";

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The directory of the downloads in the release store.
pub(super) const DOWNLOADS: &str = "downloads";

/// The media type of a JSON answer (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";
