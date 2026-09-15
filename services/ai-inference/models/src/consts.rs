//! Wire representation of the development service's model catalog.

pub const CONTENT_TYPE: &str = "application/json";
pub const MODELS: &[u8] = br#"{"object":"list","data":[{"id":"Qwen/Qwen3-0.6B","object":"model","created":0,"owned_by":"Qwen"}]}"#;
