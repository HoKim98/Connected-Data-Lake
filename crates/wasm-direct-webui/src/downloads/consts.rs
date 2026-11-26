//! The names of the answers of the release downloads.

/// The header that opens an answer to the pages of every origin (Fetch
/// Standard clause 3.2.3).
pub(super) const ACCESS_CONTROL_ALLOW_ORIGIN: &str =
    "access-control-allow-origin";

/// The value of `ACCESS_CONTROL_ALLOW_ORIGIN` that names every origin.
pub(super) const ANY: &str = "*";

/// The suffix of the name of a blob of the release store.
pub(super) const BLOB: &str = ".blob";

/// The directory of the blobs of the release store, as a path of the
/// release deployment.
pub(super) const BLOBS: &str = "/downloads/blobs/";

/// The suffix of the name of a JSON document of the releases (RFC 8259
/// clause 11), such as `manifest.json` and `controller-windows.json`.
pub(super) const DOCUMENT: &str = ".json";

/// The header that names the target of a redirection (RFC 9110 clause
/// 10.2.2).
pub(super) const LOCATION: &str = "location";

/// The scheme of the location of a blob, written before the host of the
/// request (RFC 9110 clause 4.2.2).
pub(super) const SCHEME: &str = "https://";

/// The separator of the segments of a request path (RFC 3986 clause 3.3).
pub(super) const SEPARATOR: char = '/';

/// The status of a redirection that keeps the request method (RFC 9110
/// clause 15.4.8).
pub(super) const TEMPORARY_REDIRECT: u16 = 307;
