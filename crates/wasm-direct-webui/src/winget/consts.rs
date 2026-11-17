//! The names of the WinGet REST source of the releases.

/// The match type of a keyword equal to a value in any case.
pub(super) const CASE_INSENSITIVE: &str = "CaseInsensitive";

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The match type of a keyword equal to a value byte for byte.
pub(super) const EXACT: &str = "Exact";

/// The match field of the identifier of a package.
pub(super) const IDENTIFIER: &str = "PackageIdentifier";

/// The endpoint of the information of the source.
pub(super) const INFORMATION: &str = "information";

/// The media type of every answer of the source.
pub(super) const JSON: &str = "application/json";

/// The endpoint of the manifest of a package, followed by its identifier.
pub(super) const MANIFESTS: &str = "packageManifests/";

/// The endpoint of the search of the packages.
pub(super) const SEARCH: &str = "manifestSearch";

/// The base of the source, as a path of the release deployment.
pub(super) const WINGET: &str = "/winget/";
