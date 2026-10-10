//! Every constant this crate defines.

/// The signing algorithm every string to sign names first.
pub(crate) const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// The scheme prefix an `authorization` header value opens with.
pub(crate) const AUTHORIZATION_PREFIX: &str = "AWS4-HMAC-SHA256 ";

/// The hexadecimal `SHA-256` of an empty payload, which every chunk
/// signature carries for the headers a chunk leaves unsigned.
pub(crate) const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The `authorization` header name, lower-cased as every lookup spells it.
pub(crate) const HEADER_AUTHORIZATION: &str = "authorization";

/// The `strftime` form of an `x-amz-date` timestamp.
pub(crate) const LONG_DATETIME: &str = "%Y%m%dT%H%M%SZ";

/// The terminal segment every credential scope closes with.
pub(crate) const TERMINAL: &str = "aws4_request";
