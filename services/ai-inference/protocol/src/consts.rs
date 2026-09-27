//! Inference request field and role spellings.

pub const CONTENT: &str = "content";
pub const FINISH_LENGTH: &str = "length";
pub const FINISH_STOP: &str = "stop";
pub const JSON_CONTROL_LIMIT: char = '\u{20}';
pub const OBJECT_COMPLETION: &str = "chat.completion";
pub const OBJECT_CHUNK: &str = "chat.completion.chunk";
pub const SSE_DATA: &str = "data: ";
pub const SSE_END: &str = "\n\n";
pub const SSE_DONE: &str = "data: [DONE]\n\n";
pub const MAX_COMPLETION_TOKENS: &str = "max_completion_tokens";
pub const MAX_TOKENS: &str = "max_tokens";
pub const MESSAGES: &str = "messages";
pub const MODEL: &str = "model";
pub const ROLE: &str = "role";
pub const ROLE_ASSISTANT: &str = "assistant";
pub const ROLE_DEVELOPER: &str = "developer";
pub const ROLE_SYSTEM: &str = "system";
pub const ROLE_USER: &str = "user";
pub const REASONING_EFFORT: &str = "reasoning_effort";
pub const STREAM: &str = "stream";
pub const TEMPERATURE: &str = "temperature";
pub const VALUE_FALSE: &str = "false";
pub const VALUE_NULL: &str = "null";
pub const VALUE_TRUE: &str = "true";
