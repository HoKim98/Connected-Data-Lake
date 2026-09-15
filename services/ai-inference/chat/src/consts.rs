//! Chat guest configuration and wire constants.

pub const MODEL_DIRECTORY: Option<&str> = option_env!("AI_INFERENCE_MODEL_DIR");
pub const DEFAULT_MODEL_DIRECTORY: &str = "./data/ai-inference/Qwen3-0.6B";
pub const MODEL: &str = "Qwen/Qwen3-0.6B";
pub const WEIGHTS: &str = "model.safetensors";
pub const VOCABULARY: &str = "vocab.json";
pub const MERGES: &str = "merges.txt";
pub const CATEGORIES: &str = "DerivedGeneralCategory.txt";
pub const REQUEST_BYTES: usize = 65536;
pub const MESSAGES: usize = 32;
pub const PROMPT_TOKENS: usize = 256;
pub const DEFAULT_MAX_TOKENS: usize = 16;
pub const TOKEN_BYTES: usize = 4096;
pub const ID_BYTES: usize = 16;
pub const ID_PREFIX: &str = "chatcmpl-";
pub const HEADER_CONTENT_TYPE: &str = "Content-Type";
pub const CONTENT_JSON: &str = "application/json";
pub const CONTENT_STREAM: &str = "text/event-stream";
pub const BAD_REQUEST: u16 = 400;
pub const NOT_FOUND: u16 = 404;
pub const TOO_LARGE: u16 = 413;
pub const INTERNAL_ERROR: u16 = 500;
pub const INVALID_REQUEST: &str = "invalid_request_error";
pub const SERVER_ERROR: &str = "server_error";
pub const REQUEST_ERROR: &str = "Invalid text-chat request.";
pub const SIZE_ERROR: &str = "Request body exceeds the configured capacity.";
pub const MODEL_ERROR: &str = "Requested model is unavailable.";
pub const LIMIT_ERROR: &str =
    "Requested completion length exceeds the configured capacity.";
pub const INFERENCE_ERROR: &str =
    "Model input preparation or inference failed.";
