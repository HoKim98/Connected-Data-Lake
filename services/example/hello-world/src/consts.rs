//! Constants of the hello-world guest.

/// The record every request receives.
pub(crate) const BODY: &[u8] = br#"{"name":"Alice","age":42}"#;

/// The media type of [`BODY`].
pub(crate) const CONTENT_TYPE: &str = "application/json";
