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
            .into_iter()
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
        cursor.require('{')?;
        let mut role = None;
        let mut content = None;
        loop {
            let key = cursor.text()?;
            cursor.require(':')?;
            if key.is(ROLE) && role.is_none() {
                role = Some(Role::parse(cursor.text()?)?);
            } else if key.is(CONTENT) && content.is_none() {
                content = Some(cursor.text()?);
            } else {
                return None;
            }
            if cursor.take('}') {
                break;
            }
            cursor.require(',')?;
        }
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
        if key.is(TEMPERATURE) && self.temperature.is_none() {
            self.temperature = Some(optional(cursor, real)?);
        } else if key.is(TOP_K) && self.top_k.is_none() {
            self.top_k = Some(optional(cursor, signed)?);
        } else if key.is(TOP_P) && self.top_p.is_none() {
            self.top_p = Some(optional(cursor, real)?);
        } else if key.is(MIN_P) && self.min_p.is_none() {
            self.min_p = Some(optional(cursor, real)?);
        } else if key.is(REPETITION_PENALTY)
            && self.repetition_penalty.is_none()
        {
            self.repetition_penalty = Some(optional(cursor, real)?);
        } else if key.is(MIN_TOKENS) && self.min_tokens.is_none() {
            self.min_tokens = Some(optional(cursor, Cursor::integer)?);
        } else if key.is(SEED) && self.seed.is_none() {
            self.seed = Some(optional(cursor, Cursor::integer)?);
        } else if key.is(N) && self.n.is_none() {
            self.n = Some(optional(cursor, Cursor::integer)?);
        } else if key.is(IGNORE_EOS) && self.ignore_eos.is_none() {
            self.ignore_eos = Some(boolean(cursor)?);
        } else if key.is(SKIP_SPECIAL_TOKENS)
            && self.skip_special_tokens.is_none()
        {
            self.skip_special_tokens = Some(boolean(cursor)?);
        } else {
            return Some(false);
        }
        Some(true)
    }

    /// The sampling the fields state over the `SamplingParams` defaults;
    /// `None` where a value leaves its range or the request asks for more
    /// completions than [`CHOICES`].
    fn sampling(&self) -> Option<Sampling> {
        let default = Sampling::default();
        let temperature =
            self.temperature.flatten().unwrap_or(default.temperature);
        let top_k = match self.top_k.flatten() {
            None | Some(-1) => default.top_k,
            Some(value) => usize::try_from(value).ok()?,
        };
        let top_p = self.top_p.flatten().unwrap_or(default.top_p);
        let min_p = self.min_p.flatten().unwrap_or(default.min_p);
        let repetition_penalty = self
            .repetition_penalty
            .flatten()
            .unwrap_or(default.repetition_penalty);
        let held = temperature >= 0.0
            && top_p > 0.0
            && top_p <= 1.0
            && (0.0..=1.0).contains(&min_p)
            && repetition_penalty > 0.0
            && self.n.flatten().is_none_or(|n| n == CHOICES);
        held.then_some(Sampling {
            temperature,
            top_k,
            top_p,
            min_p,
            repetition_penalty,
            min_tokens: self.min_tokens.flatten().unwrap_or(0),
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
        let mut cursor = Cursor::new(document);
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
        let mut fields = Fields::default();
        loop {
            let key = cursor.text()?;
            cursor.require(':')?;
            if key.is(MODEL) && model.is_none() {
                model = Some(cursor.text()?);
            } else if key.is(MESSAGES) && messages.is_none() {
                cursor.require('[')?;
                let mut entries = [None; CAPACITY];
                let mut count = ZERO;
                loop {
                    *entries.get_mut(count)? =
                        Some(Message::parse(&mut cursor)?);
                    count += ONE;
                    if cursor.take(']') {
                        break;
                    }
                    cursor.require(',')?;
                }
                messages = Some(entries);
            } else if (key.is(MAX_TOKENS) || key.is(MAX_COMPLETION_TOKENS))
                && max_tokens.is_none()
            {
                max_tokens = Some(if cursor.literal(VALUE_NULL) {
                    None
                } else {
                    Some(cursor.integer()?)
                });
            } else if key.is(STREAM) && stream.is_none() {
                stream = Some(if cursor.literal(VALUE_NULL) {
                    None
                } else {
                    Some(boolean(&mut cursor)?)
                });
            } else if reasoning
                && key.is(REASONING_EFFORT)
                && reasoning_effort.is_none()
            {
                let value = cursor.text()?;
                if !HARMONY_REASONINGS.iter().any(|effort| value.is(effort)) {
                    return None;
                }
                reasoning_effort = Some(value);
            } else if key.is(RETURN_TOKEN_IDS) && return_token_ids.is_none() {
                return_token_ids = Some(boolean(&mut cursor)?);
            } else if key.is(ADD_GENERATION_PROMPT)
                && add_generation_prompt.is_none()
            {
                add_generation_prompt = Some(boolean(&mut cursor)?);
            } else if key.is(CONTINUE_FINAL_MESSAGE)
                && continue_final_message.is_none()
            {
                continue_final_message = Some(boolean(&mut cursor)?);
            } else if key.is(LOGPROBS) && logprobs.is_none() {
                logprobs = Some(boolean(&mut cursor)?);
            } else if key.is(TOP_LOGPROBS_FIELD) && top_logprobs.is_none() {
                let count = cursor.integer()?;
                if count > TOP_LOGPROBS {
                    return None;
                }
                top_logprobs = Some(count);
            } else if !fields.read(&mut cursor, &key)? {
                return None;
            }
            if cursor.take('}') {
                break;
            }
            cursor.require(',')?;
        }
        let add_generation_prompt = add_generation_prompt.unwrap_or(true);
        let continue_final_message = continue_final_message.unwrap_or(false);
        if add_generation_prompt && continue_final_message {
            return None;
        }
        cursor.done().then_some(Self {
            model: model?,
            messages: messages?,
            max_tokens: max_tokens.flatten(),
            stream: stream.flatten(),
            reasoning_effort,
            return_token_ids: return_token_ids.unwrap_or(false),
            logprobs: logprobs.unwrap_or(false),
            top_logprobs: top_logprobs.unwrap_or(0),
            sampling: fields.sampling()?,
            ignore_eos: fields.ignore_eos.unwrap_or(false),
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
        let mut cursor = Cursor::new(document);
        let mut model = None;
        let mut prompt = None;
        let mut max_tokens = None;
        let mut stream = None;
        let mut return_token_ids = None;
        let mut logprobs = None;
        let mut fields = Fields::default();
        cursor.object(|cursor, key| {
            if key.is(MODEL) && model.is_none() {
                model = Some(cursor.text()?);
            } else if key.is(PROMPT) && prompt.is_none() {
                let mut tokens = Vec::new();
                prompt = Some(
                    if cursor
                        .array(|cursor| {
                            tokens.push(cursor.integer()?);
                            Some(())
                        })
                        .is_some()
                    {
                        Prompt::Tokens(tokens)
                    } else {
                        Prompt::Text(cursor.text()?)
                    },
                );
            } else if key.is(MAX_TOKENS) && max_tokens.is_none() {
                max_tokens = Some(optional(cursor, Cursor::integer)?);
            } else if key.is(STREAM) && stream.is_none() {
                stream = Some(optional(cursor, boolean)?);
            } else if key.is(RETURN_TOKEN_IDS) && return_token_ids.is_none() {
                return_token_ids = Some(boolean(cursor)?);
            } else if key.is(LOGPROBS) && logprobs.is_none() {
                let count = optional(cursor, Cursor::integer)?;
                if count.is_some_and(|count| count > TOP_LOGPROBS) {
                    return None;
                }
                logprobs = Some(count);
            } else if !fields.read(cursor, &key)? {
                return None;
            }
            Some(())
        })?;
        cursor.done().then_some(Self {
            model: model?,
            prompt: prompt?,
            max_tokens: max_tokens.flatten(),
            stream: stream.flatten(),
            ignore_eos: fields.ignore_eos.unwrap_or(false),
            return_token_ids: return_token_ids.unwrap_or(false),
            logprobs: logprobs.flatten(),
            sampling: fields.sampling()?,
            skip_special_tokens: fields.skip_special_tokens.unwrap_or(true),
        })
    }
}

/// Parses one JSON value through `value`, or `null` as `None`.
fn optional<'a, T>(
    cursor: &mut Cursor<'a>,
    value: impl FnOnce(&mut Cursor<'a>) -> Option<T>,
) -> Option<Option<T>> {
    if cursor.literal(VALUE_NULL) {
        Some(None)
    } else {
        value(cursor).map(Some)
    }
}

/// Parses one JSON integer with its optional sign.
fn signed(cursor: &mut Cursor<'_>) -> Option<i64> {
    let negative = cursor.take('-');
    let value = i64::try_from(cursor.integer()?).ok()?;
    Some(if negative { -value } else { value })
}

/// Parses one decimal digit.
fn digit(cursor: &mut Cursor<'_>) -> Option<u8> {
    (b'0'..=b'9')
        .find(|&byte| cursor.take(char::from(byte)))
        .map(|byte| byte - b'0')
}

/// Parses one JSON number as the nearest `f32`.
fn real(cursor: &mut Cursor<'_>) -> Option<f32> {
    number(cursor).map(FloatPrimitive::to_f32_rounded)
}

/// Parses one JSON number.
fn number(cursor: &mut Cursor<'_>) -> Option<f64> {
    let negative = cursor.take('-');
    let mut value = cursor.integer()?.to_f64_rounded();
    if cursor.take('.') {
        let mut scale = 1.0;
        let mut digits = 0_usize;
        while let Some(next) = digit(cursor) {
            scale /= 10.0;
            value += f64::from(next) * scale;
            digits += 1;
        }
        if digits == 0 {
            return None;
        }
    }
    if cursor.take('e') || cursor.take('E') {
        let shrink = cursor.take('-');
        if !shrink {
            cursor.take('+');
        }
        for _ in 0..cursor.integer()?.min(NUMBER_EXPONENT) {
            if shrink {
                value /= 10.0;
            } else {
                value *= 10.0;
            }
        }
    }
    Some(if negative { -value } else { value })
}

/// Parses one JSON boolean.
fn boolean(cursor: &mut Cursor<'_>) -> Option<bool> {
    if cursor.literal(VALUE_TRUE) {
        Some(true)
    } else if cursor.literal(VALUE_FALSE) {
        Some(false)
    } else {
        None
    }
}
