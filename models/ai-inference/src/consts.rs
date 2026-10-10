//! Every constant this crate defines.

/// The request field that closes the prompt with the assistant header.
pub const ADD_GENERATION_PROMPT: &str = "add_generation_prompt";
/// The request field of a message text.
pub const CONTENT: &str = "content";
/// The request field that continues the final assistant message in place.
pub const CONTINUE_FINAL_MESSAGE: &str = "continue_final_message";
/// The finish reason of a completion that reached its length limit.
pub const FINISH_LENGTH: &str = "length";
/// The finish reason of a completion that reached a stop token.
pub const FINISH_STOP: &str = "stop";
/// The request field that keeps generating past the completion-ending
/// tokens.
pub const IGNORE_EOS: &str = "ignore_eos";
/// The first character a JSON string carries unescaped.
pub const JSON_CONTROL_LIMIT: char = '\u{20}';
/// The log probability a token of zero probability reports.
pub const LOGPROB_FLOOR: f64 = -9999.0;
/// The request field of the log-probability report.
pub const LOGPROBS: &str = "logprobs";
/// The request field of the completion length, OpenAI chat spelling.
pub const MAX_COMPLETION_TOKENS: &str = "max_completion_tokens";
/// The request field of the completion length, legacy spelling.
pub const MAX_TOKENS: &str = "max_tokens";
/// The request field of the message list.
pub const MESSAGES: &str = "messages";
/// The request field of the probability floor relative to the likeliest
/// token.
pub const MIN_P: &str = "min_p";
/// The request field of the tokens generated before a stop token ends the
/// completion.
pub const MIN_TOKENS: &str = "min_tokens";
/// The request field of the model name.
pub const MODEL: &str = "model";
/// The request field of the completions per prompt.
pub const N: &str = "n";
/// The `object` of a streamed completion chunk.
pub const OBJECT_CHUNK: &str = "chat.completion.chunk";
/// The `object` of a whole completion.
pub const OBJECT_COMPLETION: &str = "chat.completion";
/// The `object` of a text completion, whole or streamed.
pub const OBJECT_TEXT_COMPLETION: &str = "text_completion";
/// The request field of a text completion's prompt.
pub const PROMPT: &str = "prompt";
/// The request field of the reasoning effort.
pub const REASONING_EFFORT: &str = "reasoning_effort";
/// The request field of the logit penalty on tokens the prompt or the
/// completion holds.
pub const REPETITION_PENALTY: &str = "repetition_penalty";
/// The request field that asks for the token ids.
pub const RETURN_TOKEN_IDS: &str = "return_token_ids";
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
/// The request field of the sampling seed.
pub const SEED: &str = "seed";
/// The request field that leaves special tokens out of the decoded text.
pub const SKIP_SPECIAL_TOKENS: &str = "skip_special_tokens";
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
/// The request field of the likeliest tokens a draw keeps.
pub const TOP_K: &str = "top_k";
/// The request field of the alternatives per token of a chat report.
pub const TOP_LOGPROBS_FIELD: &str = "top_logprobs";
/// The request field of the probability mass a draw keeps.
pub const TOP_P: &str = "top_p";
/// The JSON `false` literal.
pub const VALUE_FALSE: &str = "false";
/// The JSON `null` literal.
pub const VALUE_NULL: &str = "null";
/// The JSON `true` literal.
pub const VALUE_TRUE: &str = "true";

/// Constants of [`crate::checkpoint`].
pub mod checkpoint {
    /// The decoder shape every checkpoint publishes.
    pub const CONFIG_FILE: &str = "config.json";
    /// The JSON field naming the completion-ending tokens.
    pub const EOS_TOKEN_ID: &str = "eos_token_id";
    /// The generation defaults a checkpoint publishes beside its config.
    pub const GENERATION_CONFIG_FILE: &str = "generation_config.json";
    /// The index of a sharded checkpoint.
    pub const INDEX_FILE: &str = "model.safetensors.index.json";
    /// The safetensors key of the free-form header metadata.
    pub const METADATA: &str = "__metadata__";
    /// Bytes one checkpoint index or safetensors header occupies at most.
    pub const MAX_HEADER_BYTES: u64 = 1 << 24;
    /// Bytes of `/proc/meminfo` one budget read covers.
    pub const MEMINFO_BYTES: usize = 8192;
    /// The `/proc/meminfo` line of the memory available to new allocations.
    pub const MEMINFO_AVAILABLE: &str = "MemAvailable:";
    /// The procfs file of the host memory counters.
    pub const MEMINFO_FILE: &str = "/proc/meminfo";
    /// Bytes per `/proc/meminfo` unit.
    pub const MEMINFO_UNIT: u64 = 1024;
    /// Bytes the host keeps free beside the resident tensors.
    pub const RESIDENT_MARGIN: u64 = 1 << 30;
    /// The single-file checkpoint.
    pub const SINGLE_FILE: &str = "model.safetensors";
    /// The placement awaits its first decoding request.
    pub const STATE_IDLE: u8 = 0;
    /// One request is placing the checkpoint.
    pub const STATE_LOADING: u8 = 1;
    /// The checkpoint is placed.
    pub const STATE_PLACED: u8 = 2;
    /// The placement stopped on a rejection.
    pub const STATE_FAILED: u8 = 3;
    /// The index field mapping every tensor to its shard.
    pub const WEIGHT_MAP: &str = "weight_map";
}

/// Constants of [`crate::layer`].
pub mod layer {
    /// The smallest finite bfloat16 (`torch.finfo(torch.bfloat16).min`), the
    /// additive mask of a masked position.
    pub const MASKED: f64 = -3.3895313892515355e38;
    /// The bound `linear_ramp_factor` widens an empty YaRN range by.
    pub const RAMP_FLOOR: f64 = 0.001;
    /// The `rope_type` of the YaRN frequencies.
    pub const ROPE_YARN: &str = "yarn";
    /// `beta_fast` of a YaRN config that leaves it open.
    pub const YARN_BETA_FAST: f64 = 32.0;
    /// `beta_slow` of a YaRN config that leaves it open.
    pub const YARN_BETA_SLOW: f64 = 1.0;
    /// The logarithm scale of `get_mscale`.
    pub const YARN_MSCALE: f64 = 0.1;
}

/// Constants of [`crate::request`].
pub mod request {
    /// The completions per prompt a request receives.
    pub const CHOICES: usize = 1;
    /// The sampling temperature of a request that leaves it open
    /// (`SamplingParams.temperature`).
    pub const DEFAULT_TEMPERATURE: f32 = 1.0;
    /// The decimal exponent past which every `f64` stands at zero or
    /// infinity.
    pub const NUMBER_EXPONENT: usize = 330;
    /// The bound on alternatives per token a chat request asks for
    /// (`top_logprobs`).
    pub const TOP_LOGPROBS: usize = 20;
}

/// Constants of [`crate::sampling`].
pub(crate) mod sampling {
    /// Elements one block of the mark scan and the top-k scan covers.
    pub(crate) const BLOCK: usize = 64;
    /// The temperature below which a draw takes the likeliest token
    /// (`vllm` `_SAMPLING_EPS`).
    pub(crate) const GREEDY_BELOW: f32 = 1e-5;
    /// Lanes of the probability sum.
    pub(crate) const LANES: usize = 16;
    /// BF16 patterns, one table entry each.
    pub(crate) const PATTERNS: usize = 1 << u16::BITS;
    /// The SplitMix64 increment of the draw sequence.
    pub(crate) const SPLITMIX_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
    /// The first SplitMix64 output multiplier.
    pub(crate) const SPLITMIX_FIRST: u64 = 0xbf58_476d_1ce4_e5b9;
    /// The second SplitMix64 output multiplier.
    pub(crate) const SPLITMIX_SECOND: u64 = 0x94d0_49bb_1331_11eb;
    /// The mantissa bits of one uniform `f32` draw.
    pub(crate) const UNIT_BITS: u32 = f32::MANTISSA_DIGITS;
}

/// Constants of [`crate::serve`].
pub mod serve {
    /// The status a malformed request answers with.
    pub const BAD_REQUEST: u16 = 400;
    /// The prefix every text completion identifier carries.
    pub const COMPLETION_ID_PREFIX: &str = "cmpl-";
    /// The path of the text completions, its trailing slash trimmed.
    pub const COMPLETIONS_PATH: &str = "/v1/completions";
    /// Output tokens of a text completion request that leaves its bound
    /// open.
    pub const DEFAULT_COMPLETION_TOKENS: usize = 16;
    /// The media type one whole completion is read as.
    pub const CONTENT_JSON: &str = "application/json";
    /// The media type one streamed completion is read as.
    pub const CONTENT_STREAM: &str = "text/event-stream";
    /// The identifier of the completion a zero-length request answers.
    pub const CONTROL_ID: &str = "chatcmpl-control";
    /// The control header value of an answer the decoder left idle.
    pub const CONTROL_DECODER_IDLE: &str = "decoder-idle";
    /// Output tokens of a request that leaves its bound open.
    pub const DEFAULT_MAX_TOKENS: usize = 256;
    /// The bound on output tokens one request asks for.
    pub const GENERATION_CAPACITY: usize = 4096;
    /// The header naming the media type of a body.
    pub const HEADER_CONTENT_TYPE: &str = "Content-Type";
    /// The header marking an answer of the serving control path.
    pub const HEADER_CONTROL: &str = "X-Polytime-Control";
    /// Bytes of identifier entropy one completion carries.
    pub const ID_BYTES: usize = 16;
    /// The prefix every chat completion identifier carries.
    pub const ID_PREFIX: &str = "chatcmpl-";
    /// The status a failed decode answers with.
    pub const INTERNAL_ERROR: u16 = 500;
    /// The error family a malformed or oversized request belongs to.
    pub const INVALID_REQUEST: &str = "invalid_request_error";
    /// What a request outrunning the generation capacity states.
    pub const LIMIT_ERROR: &str =
        "Requested completion length exceeds the configured capacity.";
    /// Messages one conversation carries.
    pub const MESSAGES: usize = 32;
    /// What a request naming another model states.
    pub const MODEL_ERROR: &str = "Requested model is unavailable.";
    /// The error family a request naming another model belongs to.
    pub const MODEL_NOT_FOUND: &str = "model_not_found";
    /// The status a request naming another model answers with.
    pub const NOT_FOUND: u16 = 404;
    /// Bytes one request body occupies at most.
    pub const REQUEST_BYTES: usize = 65536;
    /// What an unreadable request states.
    pub const REQUEST_ERROR: &str = "Invalid completion request.";
    /// The separator between a model's organization and its own name.
    pub const ORGANIZATION_SEPARATOR: char = '/';
    /// Tokens one served conversation reaches, prompt and completion
    /// together.
    pub const SERVED_CONTEXT: usize = 8192;
    /// The error family a failed decode belongs to.
    pub const SERVER_ERROR: &str = "server_error";
    /// The error family a container still placing its checkpoint belongs to.
    pub const SERVICE_UNAVAILABLE: &str = "service_unavailable";
    /// What an oversized request states.
    pub const SIZE_ERROR: &str =
        "Request body exceeds the configured capacity.";
    /// The status a request outrunning the read bound answers with.
    pub const TOO_LARGE: u16 = 413;
    /// The status a container still placing its checkpoint answers with.
    pub const UNAVAILABLE: u16 = 503;
}

/// Constants of [`crate::template`].
pub mod template {
    /// The Harmony channel of the assistant's reasoning.
    pub const HARMONY_ANALYSIS: &str = "analysis";
    /// The Harmony role of the model.
    pub const HARMONY_ASSISTANT: &str = "assistant";
    /// The Harmony call token, which ends a tool-call message.
    pub const HARMONY_CALL: &str = "<|call|>";
    /// The Harmony channel token.
    pub const HARMONY_CHANNEL: &str = "<|channel|>";
    /// The Harmony channel of tool calls.
    pub const HARMONY_COMMENTARY: &str = "commentary";
    /// The Harmony constrain token, which names a call's argument format.
    pub const HARMONY_CONSTRAIN: &str = "<|constrain|>";
    /// The Harmony end token, which closes one message.
    pub const HARMONY_END: &str = "<|end|>";
    /// The recipient separator of a Harmony tool call.
    pub const HARMONY_EQUALS: &str = "=";
    /// The Harmony channel of the visible answer.
    pub const HARMONY_FINAL: &str = "final";
    /// The argument format a Harmony tool call names.
    pub const HARMONY_FORMAT: &str = "json";
    /// The recipient namespace of a Harmony tool call.
    pub const HARMONY_FUNCTIONS: &str = "functions";
    /// The Harmony message token, which opens one message body.
    pub const HARMONY_MESSAGE: &str = "<|message|>";
    /// The reasoning effort of a request that leaves it open.
    pub const HARMONY_REASONING: &str = "medium";
    /// The reasoning efforts a request names, in the template's spelling.
    pub const HARMONY_REASONINGS: [&str; 3] = ["low", "medium", "high"];
    /// The Harmony return token, which ends the final message.
    pub const HARMONY_RETURN: &str = "<|return|>";
    /// The Harmony start token, which opens one message header.
    pub const HARMONY_START: &str = "<|start|>";
    /// The system message the template opens every conversation with, up to
    /// the current date.
    pub const HARMONY_SYSTEM: &str = "You are ChatGPT, a large language model \
trained by OpenAI.\nKnowledge cutoff: 2024-06\nCurrent date: ";
    /// The system message after the current date, up to the reasoning
    /// effort.
    pub const HARMONY_SYSTEM_REASONING: &str = "\n\nReasoning: ";
    /// The system message after the reasoning effort.
    pub const HARMONY_SYSTEM_CHANNELS: &str = "\n\n# Valid channels: analysis, \
commentary, final. Channel must be included for every message.";
    /// The recipient marker of a Harmony tool call.
    pub const HARMONY_TO: &str = " to";
    /// The ChatML token that closes one message.
    pub const CHATML_END: &str = "<|im_end|>";
    /// The ChatML token that opens one message.
    pub const CHATML_START: &str = "<|im_start|>";
    /// Seconds per civil day.
    pub const DAY_SECONDS: u64 = 86_400;
    /// Days from the March-based origin of the proleptic Gregorian calendar
    /// to the Unix epoch.
    pub const EPOCH_DAYS: u64 = 719_468;
    /// Days of one 400-year Gregorian era.
    pub const ERA_DAYS: u64 = 146_097;
    /// Years of one Gregorian era.
    pub const ERA_YEARS: u64 = 400;
}

/// Constants of [`crate::tokenizer`].
pub mod tokenizer {
    /// The split expression of a `ByteLevel` pre-tokenizer that carries its
    /// own expression (`use_regex`).
    pub const BYTE_LEVEL_SPLIT: &str = r"'s|'t|'re|'ve|'m|'ll|'d| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+(?!\S)|\s+";
    /// The pre-tokenizer that maps bytes onto the BPE alphabet.
    pub const BYTE_LEVEL: &str = "ByteLevel";
    /// Characters of an unencodable fragment one rejection quotes.
    pub const FRAGMENT_CHARS: usize = 32;
    /// Bytes one `tokenizer.json` occupies at most.
    pub const MAX_TOKENIZER_BYTES: u64 = 32 << 20;
    /// The digit branch of a split expression, up to its bound.
    pub const NUMBER_BOUNDED: &str = r"\p{N}{1,";
    /// The digit branch of a split expression that takes one digit.
    pub const NUMBER_SINGLE: &str = r"|\p{N}|";
    /// The pre-tokenizer that splits text with one expression.
    pub const SPLIT: &str = "Split";
    /// The tokenizer file every checkpoint publishes.
    pub const TOKENIZER_FILE: &str = "tokenizer.json";
    /// The whitespace branch whose lookahead boundary the encoder applies
    /// itself in place of the expression engine.
    pub const WHITESPACE_LOOKAHEAD: &str = r"\s+(?!\S)|";
}
