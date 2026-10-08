//! Wire representation of the development service's model catalog.

/// The media type of [`MODELS`].
pub(crate) const CONTENT_TYPE: &str = "application/json";

/// The model catalog every `GET /v1/models` receives.
pub(crate) const MODELS: &[u8] = br#"{"object":"list","data":[{"id":"Qwen/Qwen3-0.6B","object":"model","created":0,"owned_by":"Qwen"}]}"#;
