//! The names the console guest reads.

/// The directory of the blobs of the releases, as a path of the release
/// deployment.
pub(crate) const BLOBS: &str = "/downloads/blobs/";

/// The redirection endpoint of the console that the client of an account
/// management system names (OpenID Connect Core 1.0 clause 3.1.2.1).
pub(crate) const CALLBACK: &str = "/auth/callback";

/// The settings file that the deployment mounts from its ConfigMap.
pub(crate) const CONFIG: &str = "/etc/wasm-direct-console/config.json";

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(crate) const CONTENT_TYPE: &str = "content-type";

/// The directory of the downloads of the releases, as a path of the release
/// deployment.
pub(crate) const DOWNLOADS: &str = "/downloads/";

/// The path of the page of the console and of the installation script of the
/// releases.
pub(crate) const INDEX: &str = "/";

/// The media type of a JSON answer (RFC 8259 clause 11).
pub(crate) const JSON: &str = "application/json";

/// The header that names the target of a redirection (RFC 9110 clause
/// 10.2.2).
pub(crate) const LOCATION: &str = "location";

/// The delimiter that opens the query of a URI (RFC 3986 clause 3.4).
pub(crate) const QUERY: char = '?';

/// The status of a redirection that the browser follows with `GET` (RFC 9110
/// clause 15.4.4).
pub(crate) const SEE_OTHER: u16 = 303;

/// The separator of the segments of a request path (RFC 3986 clause 3.3).
pub(crate) const SEPARATOR: char = '/';

/// The path of the settings of the deployment that its page reads.
pub(crate) const SETTINGS: &str = "/config.json";

/// The base of the WinGet REST source of the releases, as a path of the
/// release deployment.
pub(crate) const WINGET: &str = "/winget/";
