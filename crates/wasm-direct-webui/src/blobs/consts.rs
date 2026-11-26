//! The names of the answers of the release blobs.

/// The header that opens an answer to the pages of every origin (Fetch
/// Standard clause 3.2.3).
pub(super) const ACCESS_CONTROL_ALLOW_ORIGIN: &str =
    "access-control-allow-origin";

/// The value of `ACCESS_CONTROL_ALLOW_ORIGIN` that names every origin.
pub(super) const ANY: &str = "*";

/// The disposition of a blob: a download under the name that follows it
/// (RFC 6266 clause 4.2).
pub(super) const ATTACHMENT: &str = "attachment; filename=";

/// The suffix of the name of a blob of the release store.
pub(super) const BLOB: &str = ".blob";

/// The directory of the blobs of the release store, as a path of the
/// release deployment.
pub(super) const BLOBS: &str = "/downloads/blobs/";

/// The header that names the file of a download (RFC 6266 clause 4.1).
pub(super) const CONTENT_DISPOSITION: &str = "content-disposition";

/// The directory of the downloads in the release store.
pub(super) const DOWNLOADS: &str = "downloads";

/// The quotation mark around the name of a download (RFC 9110 clause
/// 5.6.4).
pub(super) const QUOTE: char = '"';

/// The separator of the segments of a store name.
pub(super) const SEPARATOR: char = '/';
