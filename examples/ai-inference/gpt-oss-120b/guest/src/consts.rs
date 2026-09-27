//! GPT-OSS-120B guest configuration and wire constants.

/// The model identity a served request names.
pub const MODEL: &str = "furiosa-ai/gpt-oss-120b";
/// Bytes one request body occupies at most.
pub const REQUEST_BYTES: usize = 65536;
/// Messages one conversation carries.
pub const MESSAGES: usize = 32;
/// Output tokens a request that states no bound receives.
pub const DEFAULT_MAX_TOKENS: usize = 256;
/// Output tokens one request may ask for.
pub const GENERATION_CAPACITY: usize = 4096;
/// Tokens one served conversation reaches, prompt and completion together.
pub const SERVED_CONTEXT: usize = 8192;
/// Bytes of identifier entropy one completion carries.
pub const ID_BYTES: usize = 16;
/// The prefix every completion identifier carries.
pub const ID_PREFIX: &str = "chatcmpl-";
/// The header naming the media type of a body.
pub const HEADER_CONTENT_TYPE: &str = "Content-Type";
/// The media type one whole completion is read as.
pub const CONTENT_JSON: &str = "application/json";
/// The media type one streamed completion is read as.
pub const CONTENT_STREAM: &str = "text/event-stream";
/// The separator between one message's role and its content.
pub const ROLE_SEPARATOR: char = '\n';
/// The separator that closes one message.
pub const MESSAGE_SEPARATOR: char = '\n';
/// The status a malformed request answers with.
pub const BAD_REQUEST: u16 = 400;
/// The status a request naming another model answers with.
pub const NOT_FOUND: u16 = 404;
/// The status a request outrunning the read bound answers with.
pub const TOO_LARGE: u16 = 413;
/// The status a failed decode answers with.
pub const INTERNAL_ERROR: u16 = 500;
/// The status a container holding no checkpoint answers with.
pub const UNAVAILABLE: u16 = 503;
/// The error family a malformed or oversized request belongs to.
pub const INVALID_REQUEST: &str = "invalid_request_error";
/// The error family a request naming another model belongs to.
pub const MODEL_NOT_FOUND: &str = "model_not_found";
/// The error family a container without a checkpoint belongs to.
pub const SERVICE_UNAVAILABLE: &str = "service_unavailable";
/// The error family a failed decode belongs to.
pub const SERVER_ERROR: &str = "server_error";
/// What an unreadable request states.
pub const REQUEST_ERROR: &str = "Invalid text-chat request.";
/// What an oversized request states.
pub const SIZE_ERROR: &str = "Request body exceeds the configured capacity.";
/// What a request naming another model states.
pub const MODEL_ERROR: &str = "Requested model is unavailable.";
/// What a request outrunning the generation capacity states.
pub const LIMIT_ERROR: &str =
    "Requested completion length exceeds the configured capacity.";
