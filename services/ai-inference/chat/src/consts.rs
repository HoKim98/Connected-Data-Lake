//! Chat guest configuration and wire constants.

/// The status of a malformed request.
pub const BAD_REQUEST: u16 = 400;
/// The Unicode general-category table of the model directory.
pub const CATEGORIES: &str = "DerivedGeneralCategory.txt";
/// The media type of a whole completion.
pub const CONTENT_JSON: &str = "application/json";
/// The media type of a streamed completion.
pub const CONTENT_STREAM: &str = "text/event-stream";
/// The completion length of a request without `max_tokens`.
pub const DEFAULT_MAX_TOKENS: usize = 16;
/// The model directory of a build without `AI_INFERENCE_MODEL_DIR`.
pub const DEFAULT_MODEL_DIRECTORY: &str = "./data/ai-inference/Qwen3-0.6B";
/// The response header naming the media type.
pub const HEADER_CONTENT_TYPE: &str = "Content-Type";
/// The random bytes of a completion id.
pub const ID_BYTES: usize = 16;
/// The prefix of a completion id.
pub const ID_PREFIX: &str = "chatcmpl-";
/// The message of a decoder failure.
pub const INFERENCE_ERROR: &str =
    "Model input preparation or inference failed.";
/// The status of a decoder failure.
pub const INTERNAL_ERROR: u16 = 500;
/// The OpenAI error type of an invalid request.
pub const INVALID_REQUEST: &str = "invalid_request_error";
/// The message of a completion length above the generation capacity.
pub const LIMIT_ERROR: &str =
    "Requested completion length exceeds the configured capacity.";
/// The merge table of the model directory.
pub const MERGES: &str = "merges.txt";
/// The message capacity of one request.
pub const MESSAGES: usize = 32;
/// The served model name.
pub const MODEL: &str = "Qwen/Qwen3-0.6B";
/// The model directory the build names through `AI_INFERENCE_MODEL_DIR`.
pub const MODEL_DIRECTORY: Option<&str> = option_env!("AI_INFERENCE_MODEL_DIR");
/// The message of a request naming another model.
pub const MODEL_ERROR: &str = "Requested model is unavailable.";
/// The status of a request naming another model.
pub const NOT_FOUND: u16 = 404;
/// The token capacity of a rendered prompt.
pub const PROMPT_TOKENS: usize = 256;
/// The byte capacity of a request body and of its rendered prompt.
pub const REQUEST_BYTES: usize = 65536;
/// The message of a malformed request.
pub const REQUEST_ERROR: &str = "Invalid text-chat request.";
/// The OpenAI error type of a decoder failure.
pub const SERVER_ERROR: &str = "server_error";
/// The message of a request body above [`REQUEST_BYTES`].
pub const SIZE_ERROR: &str = "Request body exceeds the configured capacity.";
/// The byte capacity of one detokenized piece.
pub const TOKEN_BYTES: usize = 4096;
/// The status of a request body above [`REQUEST_BYTES`].
pub const TOO_LARGE: u16 = 413;
/// The vocabulary of the model directory.
pub const VOCABULARY: &str = "vocab.json";
/// The checkpoint of the model directory.
pub const WEIGHTS: &str = "model.safetensors";
