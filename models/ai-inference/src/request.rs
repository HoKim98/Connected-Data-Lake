//! Source coordinates of the line notes: furiosa-llm 2026.3.0 `furiosa_llm/`:
//! CHAT = `server/chat_utils.py`, PARAMS = `sampling_params.py`, PROTOCOL =
//! `server/protocol.py` and UTILS = `server/utils.py`. The second line of
//! each note names where the call runs: `CPU` is the host, which parses
//! every request.

//! Completion requests over borrowed strings: chat requests with
//! const-capacity message storage ([`Chat`]) and text completion requests
//! over a token-id or text prompt ([`Completions`]).

use alloc::vec::Vec;

use dynmodel::json::{Cursor, Text};
use wasm_direct_core::{
    math::consts::{ONE, ZERO},
    primitive::{FloatPrimitive, Primitive, U64Primitive},
};

pub use crate::consts::request::TOP_LOGPROBS;
use crate::consts::{
    request::{CHOICES, DEFAULT_TEMPERATURE, NUMBER_EXPONENT},
    template::HARMONY_REASONINGS,
    *,
};

/// The author of one chat message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// The model.
    Assistant,
    /// The application developer.
    Developer,
    /// The system prompt.
    System,
    /// The end user.
    User,
}

impl Role {
    /// The OpenAI role spelling.
    pub fn name(self) -> &'static str {
        match self {
            Self::Assistant => ROLE_ASSISTANT,
            Self::Developer => ROLE_DEVELOPER,
            Self::System => ROLE_SYSTEM,
            Self::User => ROLE_USER,
        }
    }

    /// The role `value` spells.
    fn parse(value: Text<'_>) -> Option<Self> {
        [Self::Assistant, Self::Developer, Self::System, Self::User]
            // PROTOCOL:305 messages: list[ChatCompletionMessageParam]  (role)
            // CPU: the four role spellings.
            .into_iter()
            // CHAT:1192 role = message["role"]
            // CPU: the role whose spelling equals the text.
            .find(|role| value.is(role.name()))
    }
}

/// One chat message, borrowed from the request document.
#[derive(Copy, Clone, Debug)]
pub struct Message<'a> {
    /// The author.
    pub role: Role,
    /// The text, JSON escapes still encoded.
    pub content: Text<'a>,
}

impl<'a> Message<'a> {
    /// Parses one `{"role": …, "content": …}` object.
    fn parse(cursor: &mut Cursor<'a>) -> Option<Self> {
        // UTILS:103 data = orjson.loads(body)  (one message object)
        // CPU: the object's opening brace.
        cursor.require('{')?;
        let mut role = None;
        let mut content = None;
        loop {
            // UTILS:103 data = orjson.loads(body)  (a key)
            // CPU: the key string.
            let key = cursor.text()?;
            // UTILS:103 data = orjson.loads(body)
            // CPU: the colon.
            cursor.require(':')?;
            // CHAT:1192 role = message["role"]
            // CPU: the "role" key, once.
            if key.is(ROLE) && role.is_none() {
                // CHAT:1192 role = message["role"]
                // CPU: the role's spelling.
                role = Some(Role::parse(cursor.text()?)?);
            // CHAT:1193 content = message.get("content")
            // CPU: the "content" key, once.
            } else if key.is(CONTENT) && content.is_none() {
                // CHAT:1193 content = message.get("content")
                // CPU: the content string, its escapes kept.
                content = Some(cursor.text()?);
            } else {
                return None;
            }
            // UTILS:103 data = orjson.loads(body)
            // CPU: the closing brace.
            if cursor.take('}') {
                break;
            }
            // UTILS:103 data = orjson.loads(body)
            // CPU: the separator.
            cursor.require(',')?;
        }
        // UTILS:104 request = request_cls.model_…(data)
        // CPU: one message over the borrowed text.
        Some(Self {
            role: role?,
            content: content?,
        })
    }
}

/// The `furiosa_llm` `SamplingParams` of one request.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct Sampling {
    /// The logit divisor; at zero the likeliest token wins.
    pub temperature: f32,
    /// The likeliest tokens a draw keeps; zero keeps every token.
    pub top_k: usize,
    /// The probability mass of the likeliest tokens a draw keeps.
    pub top_p: f32,
    /// The probability floor relative to the likeliest token.
    pub min_p: f32,
    /// The divisor of a positive logit and the factor of a negative one,
    /// for every token the prompt or the completion holds.
    pub repetition_penalty: f32,
    /// The tokens generated before a stop token ends the completion.
    pub min_tokens: usize,
    /// The seed of the draws; `None` takes a fresh one per request.
    pub seed: Option<u64>,
}

impl Sampling {
    /// The argmax generation: every transform at its identity.
    pub const fn greedy() -> Self {
        Self {
            temperature: 0.0,
            top_k: 0,
            top_p: 1.0,
            min_p: 0.0,
            repetition_penalty: 1.0,
            min_tokens: 0,
            seed: None,
        }
    }
}

impl Default for Sampling {
    /// `SamplingParams()`: temperature one, every other transform at its
    /// identity.
    fn default() -> Self {
        Self {
            temperature: DEFAULT_TEMPERATURE,
            // PARAMS:166-185 SamplingParams(…) defaults
            // CPU: every other field at its identity.
            ..Self::greedy()
        }
    }
}

/// The `SamplingParams` fields one request names, each once.
#[derive(Default)]
struct Fields {
    temperature: Option<Option<f32>>,
    top_k: Option<Option<i64>>,
    top_p: Option<Option<f32>>,
    min_p: Option<Option<f32>>,
    repetition_penalty: Option<Option<f32>>,
    min_tokens: Option<Option<usize>>,
    seed: Option<Option<usize>>,
    n: Option<Option<usize>>,
    ignore_eos: Option<bool>,
    skip_special_tokens: Option<bool>,
}

impl Fields {
    /// Reads the value of `key` where it names a `SamplingParams` field the
    /// request names for the first time: `Some(true)` once read,
    /// `Some(false)` for every other key, `None` for a malformed value.
    fn read(
        &mut self,
        cursor: &mut Cursor<'_>,
        key: &Text<'_>,
    ) -> Option<bool> {
        // PROTOCOL:311 temperature: float | None = None
        // CPU: the key, once.
        if key.is(TEMPERATURE) && self.temperature.is_none() {
            // PROTOCOL:311 temperature: float | None = None
            // CPU: a number or null.
            self.temperature = Some(optional(cursor, real)?);
        // PROTOCOL:317 top_k: int | None = None
        // CPU: the key, once.
        } else if key.is(TOP_K) && self.top_k.is_none() {
            // PROTOCOL:317 top_k: int | None = None
            // CPU: a signed integer or null.
            self.top_k = Some(optional(cursor, signed)?);
        // PROTOCOL:314 top_p: float | None = None
        // CPU: the key, once.
        } else if key.is(TOP_P) && self.top_p.is_none() {
            // PROTOCOL:314 top_p: float | None = None
            // CPU: a number or null.
            self.top_p = Some(optional(cursor, real)?);
        // PROTOCOL:318 min_p: float | None = None
        // CPU: the key, once.
        } else if key.is(MIN_P) && self.min_p.is_none() {
            // PROTOCOL:318 min_p: float | None = None
            // CPU: a number or null.
            self.min_p = Some(optional(cursor, real)?);
        // PROTOCOL:319 repetition_penalty: float | None = None
        // CPU: the key.
        } else if key.is(REPETITION_PENALTY)
            // PROTOCOL:319 repetition_penalty: float | None = None
            // CPU: once.
            && self.repetition_penalty.is_none()
        {
            // PROTOCOL:319 repetition_penalty: float | None = None
            // CPU: a number or null.
            self.repetition_penalty = Some(optional(cursor, real)?);
        // PROTOCOL:324 min_tokens: int = 0
        // CPU: the key, once.
        } else if key.is(MIN_TOKENS) && self.min_tokens.is_none() {
            // PROTOCOL:324 min_tokens: int = 0
            // CPU: an integer or null.
            self.min_tokens = Some(optional(cursor, Cursor::integer)?);
        // PROTOCOL:413 seed: int | None = None
        // CPU: the key, once.
        } else if key.is(SEED) && self.seed.is_none() {
            // PROTOCOL:413 seed: int | None = None
            // CPU: an integer or null.
            self.seed = Some(optional(cursor, Cursor::integer)?);
        // PROTOCOL:310 n: int | None = 1
        // CPU: the key, once.
        } else if key.is(N) && self.n.is_none() {
            // PROTOCOL:310 n: int | None = 1
            // CPU: an integer or null.
            self.n = Some(optional(cursor, Cursor::integer)?);
        // PROTOCOL:322 ignore_eos: bool = False
        // CPU: the key, once.
        } else if key.is(IGNORE_EOS) && self.ignore_eos.is_none() {
            // PROTOCOL:322 ignore_eos: bool = False
            // CPU: a boolean.
            self.ignore_eos = Some(boolean(cursor)?);
        // PROTOCOL:325 skip_special_tokens: bool = True
        // CPU: the key.
        } else if key.is(SKIP_SPECIAL_TOKENS)
            // PROTOCOL:325 skip_special_tokens: bool = True
            // CPU: once.
            && self.skip_special_tokens.is_none()
        {
            // PROTOCOL:325 skip_special_tokens: bool = True
            // CPU: a boolean.
            self.skip_special_tokens = Some(boolean(cursor)?);
        } else {
            // UTILS:104 request_cls.model_…(data)  (another field)
            // CPU: the key left to the caller.
            return Some(false);
        }
        // UTILS:104 request_cls.model_…(data)
        // CPU: the field read.
        Some(true)
    }

    /// The sampling the fields state over the `SamplingParams` defaults;
    /// `None` where a value leaves its range or the request asks for more
    /// completions than [`CHOICES`].
    fn sampling(&self) -> Option<Sampling> {
        // PARAMS:172-175 temperature: float = 1.0, top_p: float = 1.0, …
        // CPU: the SamplingParams defaults.
        let default = Sampling::default();
        let temperature =
            // PROTOCOL:422-423 if (temperature := self.temperature) is None:
            // CPU: the request's temperature or the default.
            self.temperature.flatten().unwrap_or(default.temperature);
        // PROTOCOL:426-427 if (top_k := self.top_k) is None:
        // CPU: the request's top_k.
        let top_k = match self.top_k.flatten() {
            None | Some(-1) => default.top_k,
            // PARAMS:316-317 if self.top_k < -1 or self.top_k == 0: raise
            // CPU: the count as usize; a negative count fails.
            Some(value) => usize::try_from(value).ok()?,
        };
        // PROTOCOL:424-425 if (top_p := self.top_p) is None:
        // CPU: the request's top_p or the default.
        let top_p = self.top_p.flatten().unwrap_or(default.top_p);
        // PROTOCOL:428-429 if (min_p := self.min_p) is None:
        // CPU: the request's min_p or the default.
        let min_p = self.min_p.flatten().unwrap_or(default.min_p);
        let repetition_penalty = self
            .repetition_penalty
            // PROTOCOL:430-431 if (repetition_penalty := …) is None:
            // CPU: the request's penalty.
            .flatten()
            // PARAMS:171 repetition_penalty: float = 1.0
            // CPU: the default penalty.
            .unwrap_or(default.repetition_penalty);
        let held = temperature >= 0.0
            && top_p > 0.0
            && top_p <= 1.0
            // PARAMS:319 "min_p must be in [0, 1]"
            // CPU: min_p inside [0, 1].
            && (0.0..=1.0).contains(&min_p)
            && repetition_penalty > 0.0
            // PARAMS:291-294 if self.n < 1 … if self.n > 1: raise
            // CPU: one choice alone.
            && self.n.flatten().is_none_or(|n| n == CHOICES);
        // PARAMS:166-211 SamplingParams(…) and its argument checks
        // CPU: the sampling once every range holds.
        held.then_some(Sampling {
            temperature,
            top_k,
            top_p,
            min_p,
            repetition_penalty,
            // PROTOCOL:324 min_tokens: int = 0
            // CPU: the request's count or zero.
            min_tokens: self.min_tokens.flatten().unwrap_or(0),
            // PROTOCOL:413 seed: int | None = None
            // CPU: the seed as u64.
            seed: self.seed.flatten().map(U64Primitive::to_u64),
        })
    }
}

/// One chat-completions request with room for `MESSAGES` messages.
#[derive(Debug)]
pub struct Chat<'a, const MESSAGES: usize> {
    /// The requested model name.
    pub model: Text<'a>,
    /// The messages in request order.
    pub messages: [Option<Message<'a>>; MESSAGES],
    /// The completion length limit.
    pub max_tokens: Option<usize>,
    /// The streaming switch.
    pub stream: Option<bool>,
    /// The reasoning effort a reasoning template renders.
    pub reasoning_effort: Option<Text<'a>>,
    /// Whether the response carries the token ids.
    pub return_token_ids: bool,
    /// Whether the response carries per-token log probabilities.
    pub logprobs: bool,
    /// The alternatives per token of the log-probability report.
    pub top_logprobs: usize,
    /// The draw of every generated token.
    pub sampling: Sampling,
    /// Whether the generation runs past the completion-ending tokens.
    pub ignore_eos: bool,
    /// Whether the decoded text leaves special tokens out.
    pub skip_special_tokens: bool,
    /// Whether the prompt closes with the assistant header.
    pub add_generation_prompt: bool,
    /// Whether the final assistant message continues in place.
    pub continue_final_message: bool,
}

impl<'a, const CAPACITY: usize> Chat<'a, CAPACITY> {
    /// Parses the supported text-chat fields and the `SamplingParams`
    /// fields; `reasoning` admits `reasoning_effort`. Unknown fields,
    /// duplicates, malformed strings, values out of range, missing required
    /// fields and capacity overflow fail. Parsing keeps the request as
    /// written; model policy belongs to the caller.
    pub fn parse(document: &'a str, reasoning: bool) -> Option<Self> {
        // UTILS:102-103 body = await raw_request.body(); orjson.loads(body)
        // CPU: a JSON cursor over the body.
        let mut cursor = Cursor::new(document);
        // UTILS:103 data = orjson.loads(body)
        // CPU: the opening brace.
        cursor.require('{')?;
        let mut model = None;
        let mut messages = None;
        let mut max_tokens = None;
        let mut stream = None;
        let mut reasoning_effort = None;
        let mut return_token_ids = None;
        let mut logprobs = None;
        let mut top_logprobs = None;
        let mut add_generation_prompt = None;
        let mut continue_final_message = None;
        // PROTOCOL:420 def to_sampling_params(self, default_sampling_params)
        // CPU: no SamplingParams field read yet.
        let mut fields = Fields::default();
        loop {
            // UTILS:103 data = orjson.loads(body)  (a key)
            // CPU: the key string.
            let key = cursor.text()?;
            // UTILS:103 data = orjson.loads(body)
            // CPU: the colon.
            cursor.require(':')?;
            // PROTOCOL:306 model: str
            // CPU: the "model" key, once.
            if key.is(MODEL) && model.is_none() {
                // PROTOCOL:306 model: str
                // CPU: the model name string.
                model = Some(cursor.text()?);
            // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
            // CPU: the "messages" key, once.
            } else if key.is(MESSAGES) && messages.is_none() {
                // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
                // CPU: the list's opening bracket.
                cursor.require('[')?;
                let mut entries = [None; CAPACITY];
                let mut count = ZERO;
                loop {
                    // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
                    // CPU: the next slot; a list past the capacity fails.
                    *entries.get_mut(count)? =
                        // PROTOCOL:305 ChatCompletionMessageParam
                        // CPU: one message.
                        Some(Message::parse(&mut cursor)?);
                    count += ONE;
                    // PROTOCOL:305 messages: list[…]
                    // CPU: the closing bracket.
                    if cursor.take(']') {
                        break;
                    }
                    // PROTOCOL:305 messages: list[…]
                    // CPU: the separator.
                    cursor.require(',')?;
                }
                // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
                // CPU: the messages held.
                messages = Some(entries);
            // PROTOCOL:328,332 max_tokens: …, max_completion_tokens: int | None
            // CPU: either key.
            } else if (key.is(MAX_TOKENS) || key.is(MAX_COMPLETION_TOKENS))
                // PROTOCOL:328,332 max_tokens, max_completion_tokens
                // CPU: once.
                && max_tokens.is_none()
            {
                // PROTOCOL:332 max_completion_tokens: int | None = None
                // CPU: null or an integer.
                max_tokens = Some(if cursor.literal(VALUE_NULL) {
                    None
                } else {
                    // PROTOCOL:332 max_completion_tokens: int | None = None
                    // CPU: the integer.
                    Some(cursor.integer()?)
                });
            // PROTOCOL:312 stream: bool | None = False
            // CPU: the key, once.
            } else if key.is(STREAM) && stream.is_none() {
                // PROTOCOL:312 stream: bool | None = False
                // CPU: null or a boolean.
                stream = Some(if cursor.literal(VALUE_NULL) {
                    None
                } else {
                    // PROTOCOL:312 stream: bool | None = False
                    // CPU: the boolean.
                    Some(boolean(&mut cursor)?)
                });
            } else if reasoning
                // PROTOCOL:412 reasoning_effort: Literal["low", …]
                // CPU: the key, for a reasoning template alone.
                && key.is(REASONING_EFFORT)
                // PROTOCOL:412 reasoning_effort
                // CPU: once.
                && reasoning_effort.is_none()
            {
                // PROTOCOL:412 reasoning_effort
                // CPU: the effort string.
                let value = cursor.text()?;
                // PROTOCOL:412 Literal["low", "medium", "high"]
                // CPU: any other value fails.
                if !HARMONY_REASONINGS.iter().any(|effort| value.is(effort)) {
                    return None;
                }
                // PROTOCOL:412 reasoning_effort
                // CPU: the effort held.
                reasoning_effort = Some(value);
            // PROTOCOL:390 return_token_ids: bool | None = Field(
            // CPU: the key, once.
            } else if key.is(RETURN_TOKEN_IDS) && return_token_ids.is_none() {
                // PROTOCOL:390 return_token_ids: bool | None = Field(
                // CPU: a boolean.
                return_token_ids = Some(boolean(&mut cursor)?);
            // PROTOCOL:364 add_generation_prompt: bool = True
            // CPU: the key.
            } else if key.is(ADD_GENERATION_PROMPT)
                // PROTOCOL:364 add_generation_prompt: bool = True
                // CPU: once.
                && add_generation_prompt.is_none()
            {
                // PROTOCOL:364 add_generation_prompt: bool = True
                // CPU: a boolean.
                add_generation_prompt = Some(boolean(&mut cursor)?);
            // PROTOCOL:1132 continue_final_message: bool = Field(
            // CPU: the key.
            } else if key.is(CONTINUE_FINAL_MESSAGE)
                // PROTOCOL:1132 continue_final_message: bool = Field(
                // CPU: once.
                && continue_final_message.is_none()
            {
                // PROTOCOL:1132 continue_final_message: bool = Field(
                // CPU: a boolean.
                continue_final_message = Some(boolean(&mut cursor)?);
            // PROTOCOL:307 logprobs: bool | None = False
            // CPU: the key, once.
            } else if key.is(LOGPROBS) && logprobs.is_none() {
                // PROTOCOL:307 logprobs: bool | None = False
                // CPU: a boolean.
                logprobs = Some(boolean(&mut cursor)?);
            // PROTOCOL:308 top_logprobs: int | None = None
            // CPU: the key, once.
            } else if key.is(TOP_LOGPROBS_FIELD) && top_logprobs.is_none() {
                // PROTOCOL:308 top_logprobs: int | None = None
                // CPU: the count.
                let count = cursor.integer()?;
                if count > TOP_LOGPROBS {
                    return None;
                }
                // PROTOCOL:308 top_logprobs: int | None = None
                // CPU: the count held.
                top_logprobs = Some(count);
            // PROTOCOL:310-325 the SamplingParams fields
            // CPU: a sampling field; any other key fails.
            } else if !fields.read(&mut cursor, &key)? {
                return None;
            }
            // UTILS:103 data = orjson.loads(body)
            // CPU: the closing brace.
            if cursor.take('}') {
                break;
            }
            // UTILS:103 data = orjson.loads(body)
            // CPU: the separator.
            cursor.require(',')?;
        }
        // PROTOCOL:364 add_generation_prompt: bool = True
        // CPU: true by default.
        let add_generation_prompt = add_generation_prompt.unwrap_or(true);
        // PROTOCOL:1133 default=False
        // CPU: false by default.
        let continue_final_message = continue_final_message.unwrap_or(false);
        if add_generation_prompt && continue_final_message {
            return None;
        }
        // UTILS:104 request = request_cls.model_…(data)
        // CPU: the request once the body ends.
        cursor.done().then_some(Self {
            model: model?,
            messages: messages?,
            // PROTOCOL:432 max_tokens := self.max_completion_tokens or …
            // CPU: the length limit or none.
            max_tokens: max_tokens.flatten(),
            // PROTOCOL:312 stream: bool | None = False
            // CPU: the switch or none.
            stream: stream.flatten(),
            reasoning_effort,
            // PROTOCOL:390-391 return_token_ids: … default=None
            // CPU: false by default.
            return_token_ids: return_token_ids.unwrap_or(false),
            // PROTOCOL:307 logprobs: bool | None = False
            // CPU: false by default.
            logprobs: logprobs.unwrap_or(false),
            // PROTOCOL:473 logprobs=self.top_logprobs if self.logprobs …
            // CPU: zero alternatives by default.
            top_logprobs: top_logprobs.unwrap_or(0),
            // PROTOCOL:420 def to_sampling_params(self, …)
            // CPU: the SamplingParams of the request.
            sampling: fields.sampling()?,
            // PROTOCOL:322 ignore_eos: bool = False
            // CPU: false by default.
            ignore_eos: fields.ignore_eos.unwrap_or(false),
            // PROTOCOL:325 skip_special_tokens: bool = True
            // CPU: true by default.
            skip_special_tokens: fields.skip_special_tokens.unwrap_or(true),
            add_generation_prompt,
            continue_final_message,
        })
    }
}

/// The prompt of one text completion request.
#[derive(Debug)]
pub enum Prompt<'a> {
    /// Token ids, decoded as given.
    Tokens(Vec<usize>),
    /// Text the tokenizer encodes, JSON escapes still encoded.
    Text(Text<'a>),
}

/// One text completion request.
#[derive(Debug)]
pub struct Completions<'a> {
    /// The requested model name.
    pub model: Text<'a>,
    /// The prompt the generation continues.
    pub prompt: Prompt<'a>,
    /// The completion length limit.
    pub max_tokens: Option<usize>,
    /// The streaming switch.
    pub stream: Option<bool>,
    /// Whether the generation runs past the completion-ending tokens.
    pub ignore_eos: bool,
    /// Whether the response carries the token ids.
    pub return_token_ids: bool,
    /// The alternatives per token of the log-probability report; `None`
    /// leaves the report out.
    pub logprobs: Option<usize>,
    /// The draw of every generated token.
    pub sampling: Sampling,
    /// Whether the decoded text leaves special tokens out.
    pub skip_special_tokens: bool,
}

impl<'a> Completions<'a> {
    /// Parses the supported text completion fields and the
    /// `SamplingParams` fields. Unknown fields, duplicates, malformed values,
    /// values out of range and missing required fields fail; the length
    /// default belongs to the caller.
    pub fn parse(document: &'a str) -> Option<Self> {
        // UTILS:102-103 body = await raw_request.body(); orjson.loads(body)
        // CPU: a JSON cursor over the body.
        let mut cursor = Cursor::new(document);
        let mut model = None;
        let mut prompt = None;
        let mut max_tokens = None;
        let mut stream = None;
        let mut return_token_ids = None;
        let mut logprobs = None;
        // PROTOCOL:752 def to_sampling_params(
        // CPU: no SamplingParams field read yet.
        let mut fields = Fields::default();
        // UTILS:103 data = orjson.loads(body)  (the body object)
        // CPU: each key of the body object.
        cursor.object(|cursor, key| {
            // PROTOCOL:666 model: str
            // CPU: the "model" key, once.
            if key.is(MODEL) && model.is_none() {
                // PROTOCOL:666 model: str
                // CPU: the model name string.
                model = Some(cursor.text()?);
            // PROTOCOL:667 prompt: str | list[str] | list[int] | …
            // CPU: the "prompt" key, once.
            } else if key.is(PROMPT) && prompt.is_none() {
                // PROTOCOL:667 prompt: … list[int]
                // CPU: the empty id list.
                let mut tokens = Vec::new();
                // PROTOCOL:667 prompt: str | … | list[int]
                // CPU: the prompt held.
                prompt = Some(
                    if cursor
                        // PROTOCOL:667 prompt: … list[int]
                        // CPU: a JSON array of ids.
                        .array(|cursor| {
                            // PROTOCOL:667 prompt: … list[int]
                            // CPU: each id.
                            tokens.push(cursor.integer()?);
                            // UTILS:103 data = orjson.loads(body)
                            // CPU: the id read.
                            Some(())
                        })
                        // PROTOCOL:667 prompt: … list[int]
                        // CPU: an array read whole.
                        .is_some()
                    {
                        // PROTOCOL:667 prompt: … list[int]
                        // CPU: the token-id prompt.
                        Prompt::Tokens(tokens)
                    } else {
                        // PROTOCOL:667 prompt: str
                        // CPU: the text prompt, its escapes kept.
                        Prompt::Text(cursor.text()?)
                    },
                );
            // PROTOCOL:671 max_tokens: int | None = 16
            // CPU: the key, once.
            } else if key.is(MAX_TOKENS) && max_tokens.is_none() {
                // PROTOCOL:671 max_tokens: int | None = 16
                // CPU: an integer or null.
                max_tokens = Some(optional(cursor, Cursor::integer)?);
            // PROTOCOL:676 stream: bool | None = False
            // CPU: the key, once.
            } else if key.is(STREAM) && stream.is_none() {
                // PROTOCOL:676 stream: bool | None = False
                // CPU: a boolean or null.
                stream = Some(optional(cursor, boolean)?);
            // PROTOCOL:695 return_token_ids: bool | None = Field(
            // CPU: the key, once.
            } else if key.is(RETURN_TOKEN_IDS) && return_token_ids.is_none() {
                // PROTOCOL:695 return_token_ids: bool | None = Field(
                // CPU: a boolean.
                return_token_ids = Some(boolean(cursor)?);
            // PROTOCOL:669 logprobs: int | None = None
            // CPU: the key, once.
            } else if key.is(LOGPROBS) && logprobs.is_none() {
                // PROTOCOL:669 logprobs: int | None = None
                // CPU: an integer or null.
                let count = optional(cursor, Cursor::integer)?;
                // PROTOCOL:669 logprobs: int | None = None
                // CPU: a count past the report width fails.
                if count.is_some_and(|count| count > TOP_LOGPROBS) {
                    return None;
                }
                // PROTOCOL:669 logprobs: int | None = None
                // CPU: the count held.
                logprobs = Some(count);
            // PROTOCOL:673-687 the SamplingParams fields
            // CPU: a sampling field; any other key fails.
            } else if !fields.read(cursor, &key)? {
                return None;
            }
            // UTILS:103 data = orjson.loads(body)
            // CPU: the key read.
            Some(())
        })?;
        // UTILS:104 request = request_cls.model_…(data)
        // CPU: the request once the body ends.
        cursor.done().then_some(Self {
            model: model?,
            prompt: prompt?,
            // PROTOCOL:671 max_tokens: int | None = 16
            // CPU: the length limit or none.
            max_tokens: max_tokens.flatten(),
            // PROTOCOL:676 stream: bool | None = False
            // CPU: the switch or none.
            stream: stream.flatten(),
            // PROTOCOL:684 ignore_eos: bool = False
            // CPU: false by default.
            ignore_eos: fields.ignore_eos.unwrap_or(false),
            // PROTOCOL:695 return_token_ids: bool | None = Field(
            // CPU: false by default.
            return_token_ids: return_token_ids.unwrap_or(false),
            // PROTOCOL:803 logprobs=self.logprobs
            // CPU: the report width or none.
            logprobs: logprobs.flatten(),
            // PROTOCOL:752 def to_sampling_params(
            // CPU: the SamplingParams of the request.
            sampling: fields.sampling()?,
            // PROTOCOL:687 skip_special_tokens: bool = True
            // CPU: true by default.
            skip_special_tokens: fields.skip_special_tokens.unwrap_or(true),
        })
    }
}

/// Parses one JSON value through `value`, or `null` as `None`.
fn optional<'a, T>(
    cursor: &mut Cursor<'a>,
    value: impl FnOnce(&mut Cursor<'a>) -> Option<T>,
) -> Option<Option<T>> {
    // UTILS:103 data = orjson.loads(body)  (null reads None)
    // CPU: JSON null.
    if cursor.literal(VALUE_NULL) {
        // UTILS:103 data = orjson.loads(body)  (None)
        // CPU: the null value.
        Some(None)
    } else {
        // UTILS:103 data = orjson.loads(body)
        // CPU: the value through its reader.
        value(cursor).map(Some)
    }
}

/// Parses one JSON integer with its optional sign.
fn signed(cursor: &mut Cursor<'_>) -> Option<i64> {
    // UTILS:103 data = orjson.loads(body)  (a signed integer)
    // CPU: the sign.
    let negative = cursor.take('-');
    // UTILS:103 data = orjson.loads(body)  (an int)
    // CPU: the digits as i64.
    let value = i64::try_from(cursor.integer()?).ok()?;
    // UTILS:103 data = orjson.loads(body)  (an int)
    // CPU: the signed value.
    Some(if negative { -value } else { value })
}

/// Parses one decimal digit.
fn digit(cursor: &mut Cursor<'_>) -> Option<u8> {
    (b'0'..=b'9')
        // UTILS:103 data = orjson.loads(body)  (a digit)
        // CPU: one decimal digit.
        .find(|&byte| cursor.take(char::from(byte)))
        // UTILS:103 data = orjson.loads(body)  (a digit)
        // CPU: its value.
        .map(|byte| byte - b'0')
}

/// Parses one JSON number as the nearest `f32`.
fn real(cursor: &mut Cursor<'_>) -> Option<f32> {
    // PROTOCOL:311 temperature: float  (an f32 SamplingParams field)
    // CPU: the number rounded to f32.
    number(cursor).map(FloatPrimitive::to_f32_rounded)
}

/// Parses one JSON number.
fn number(cursor: &mut Cursor<'_>) -> Option<f64> {
    // UTILS:103 data = orjson.loads(body)  (a JSON number)
    // CPU: the sign.
    let negative = cursor.take('-');
    // UTILS:103 data = orjson.loads(body)  (a JSON number)
    // CPU: the integer part as f64.
    let mut value = cursor.integer()?.to_f64_rounded();
    // UTILS:103 data = orjson.loads(body)  (a JSON number)
    // CPU: the fraction point.
    if cursor.take('.') {
        let mut scale = 1.0;
        let mut digits = 0_usize;
        // UTILS:103 data = orjson.loads(body)  (a JSON number)
        // CPU: each fraction digit.
        while let Some(next) = digit(cursor) {
            scale /= 10.0;
            // UTILS:103 data = orjson.loads(body)  (a JSON number)
            // CPU: the digit's weight added.
            value += f64::from(next) * scale;
            digits += 1;
        }
        if digits == 0 {
            return None;
        }
    }
    // UTILS:103 data = orjson.loads(body)  (a JSON number)
    // CPU: the exponent mark.
    if cursor.take('e') || cursor.take('E') {
        // UTILS:103 data = orjson.loads(body)  (a JSON number)
        // CPU: the exponent's sign.
        let shrink = cursor.take('-');
        if !shrink {
            // UTILS:103 data = orjson.loads(body)  (a JSON number)
            // CPU: an explicit plus sign.
            cursor.take('+');
        }
        // UTILS:103 data = orjson.loads(body)  (a JSON number)
        // CPU: the power of ten, its exponent bounded.
        for _ in 0..cursor.integer()?.min(NUMBER_EXPONENT) {
            if shrink {
                value /= 10.0;
            } else {
                value *= 10.0;
            }
        }
    }
    // UTILS:103 data = orjson.loads(body)  (a JSON number)
    // CPU: the signed value.
    Some(if negative { -value } else { value })
}

/// Parses one JSON boolean.
fn boolean(cursor: &mut Cursor<'_>) -> Option<bool> {
    // UTILS:103 data = orjson.loads(body)  (true)
    // CPU: the true literal.
    if cursor.literal(VALUE_TRUE) {
        // UTILS:103 data = orjson.loads(body)  (True)
        // CPU: true.
        Some(true)
    // UTILS:103 data = orjson.loads(body)  (false)
    // CPU: the false literal.
    } else if cursor.literal(VALUE_FALSE) {
        // UTILS:103 data = orjson.loads(body)  (False)
        // CPU: false.
        Some(false)
    } else {
        None
    }
}
