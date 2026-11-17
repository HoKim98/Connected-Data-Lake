//! The media types of the file name extensions.

/// The media type of a file whose extension stands outside `MEDIA_TYPES`
/// (RFC 2046 clause 4.5.1).
pub(super) const DEFAULT: &str = "application/octet-stream";

/// The media type of each file name extension a web page loads, in the
/// alphabetical order of the extensions (RFC 6838 registrations).
pub(super) const MEDIA_TYPES: [(&str, &str); 9] = [
    ("css", "text/css; charset=utf-8"),
    ("html", "text/html; charset=utf-8"),
    ("ico", "image/vnd.microsoft.icon"),
    ("js", "text/javascript; charset=utf-8"),
    ("json", "application/json"),
    ("png", "image/png"),
    ("svg", "image/svg+xml"),
    ("txt", "text/plain; charset=utf-8"),
    ("woff2", "font/woff2"),
];
