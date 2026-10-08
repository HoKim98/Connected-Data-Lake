//! Inference request field and role spellings.

/// The request field of a message text.
pub const CONTENT: &str = "content";
/// The finish reason of a completion that reached its length limit.
pub const FINISH_LENGTH: &str = "length";
/// The finish reason of a completion that reached a stop token.
pub const FINISH_STOP: &str = "stop";
/// The first character a JSON string carries unescaped.
pub const JSON_CONTROL_LIMIT: char = '\u{20}';
/// The request field of the completion length, OpenAI chat spelling.
pub const MAX_COMPLETION_TOKENS: &str = "max_completion_tokens";
/// The request field of the completion length, legacy spelling.
pub const MAX_TOKENS: &str = "max_tokens";
/// The request field of the message list.
pub const MESSAGES: &str = "messages";
/// The request field of the model name.
pub const MODEL: &str = "model";
/// The `object` of a streamed completion chunk.
pub const OBJECT_CHUNK: &str = "chat.completion.chunk";
/// The `object` of a whole completion.
pub const OBJECT_COMPLETION: &str = "chat.completion";
/// The request field of the GPT-OSS reasoning effort.
pub const REASONING_EFFORT: &str = "reasoning_effort";
/// The request field of a message role.
pub const ROLE: &str = "role";
/// The assistant role.
pub const ROLE_ASSISTANT: &str = "assistant";
/// The developer role.
pub const ROLE_DEVELOPER: &str = "developer";
/// The system role.
pub const ROLE_SYSTEM: &str = "system";
/// The user role.
pub const ROLE_USER: &str = "user";
/// The prefix of one server-sent event.
pub const SSE_DATA: &str = "data: ";
/// The event that closes a completion stream.
pub const SSE_DONE: &str = "data: [DONE]\n\n";
/// The terminator of one server-sent event.
pub const SSE_END: &str = "\n\n";
/// The request field of the streaming switch.
pub const STREAM: &str = "stream";
/// The request field of the sampling temperature.
pub const TEMPERATURE: &str = "temperature";
/// The JSON `false` literal.
pub const VALUE_FALSE: &str = "false";
/// The JSON `null` literal.
pub const VALUE_NULL: &str = "null";
/// The JSON `true` literal.
pub const VALUE_TRUE: &str = "true";

/// Constants of [`crate::request`].
pub mod request {
    /// Alternatives per token a chat request may ask for (`top_logprobs`).
    pub const TOP_LOGPROBS: usize = 20;
}

/// Constants of [`crate::sampling`].
pub(crate) mod sampling {
    /// Elements one block of the mark scan and the top-k scan covers.
    pub(crate) const BLOCK: usize = 64;
    /// Lanes of the probability sum.
    pub(crate) const LANES: usize = 16;
    /// BF16 patterns, one table entry each.
    pub(crate) const PATTERNS: usize = 1 << u16::BITS;
}
