//! Every constant this crate defines.

/// The scheme prefix an `authorization` header value opens with.
pub(crate) const AUTHORIZATION_PREFIX: &str = "AWS4-HMAC-SHA256 ";

/// The `authorization` header name, lower-cased as every lookup spells it.
pub(crate) const HEADER_AUTHORIZATION: &str = "authorization";

/// The upper-case hexadecimal digits a percent-encoded byte takes.
pub(crate) const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// The `strftime` form of an `x-amz-date` timestamp.
pub(crate) const LONG_DATETIME: &str = "%Y%m%dT%H%M%SZ";

/// The `strftime` form of a credential scope date.
pub(crate) const SHORT_DATE: &str = "%Y%m%d";
