//! Text-chat requests with const-capacity message storage and borrowed strings.

use dynmodel::json::{Cursor, Text};
use wasm_direct_core::math::consts::{ONE, ZERO};

pub use crate::consts::request::TOP_LOGPROBS;
use crate::consts::*;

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
    /// The GPT-OSS reasoning effort.
    pub reasoning_effort: Option<Text<'a>>,
    /// Whether the response carries the token ids.
    pub return_token_ids: bool,
    /// Whether the response carries per-token log probabilities.
    pub logprobs: bool,
    /// The alternatives per token of the log-probability report.
    pub top_logprobs: usize,
}

impl<'a, const CAPACITY: usize> Chat<'a, CAPACITY> {
    /// Parses the supported text-chat fields. Unknown fields, duplicates,
    /// malformed strings, missing required fields and capacity overflow fail.
    /// Parsing keeps the request as written; defaults and model policy belong
    /// to the caller.
    pub fn parse(document: &'a str) -> Option<Self> {
        Self::parse_with_options(document, false)
    }

    /// Parses the published GPT-OSS request fields while requiring a
    /// deterministic temperature for this decoder's argmax generation.
    pub fn parse_gpt_oss(document: &'a str) -> Option<Self> {
        Self::parse_with_options(document, true)
    }

    /// Parses the request; `gpt_oss` admits `reasoning_effort`.
    fn parse_with_options(document: &'a str, gpt_oss: bool) -> Option<Self> {
        let mut cursor = Cursor::new(document);
        cursor.require('{')?;
        let mut model = None;
        let mut messages = None;
        let mut max_tokens = None;
        let mut stream = None;
        let mut reasoning_effort = None;
        let mut temperature_seen = false;
        let mut return_token_ids = None;
        let mut logprobs = None;
        let mut top_logprobs = None;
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
            } else if gpt_oss
                && key.is(REASONING_EFFORT)
                && reasoning_effort.is_none()
            {
                let value = cursor.text()?;
                if !value.is("low") && !value.is("medium") && !value.is("high")
                {
                    return None;
                }
                reasoning_effort = Some(value);
            } else if key.is(TEMPERATURE) && !temperature_seen {
                if !cursor.literal("0.0") && !cursor.literal("0") {
                    return None;
                }
                temperature_seen = true;
            } else if key.is("return_token_ids") && return_token_ids.is_none() {
                return_token_ids = Some(boolean(&mut cursor)?);
            } else if key.is("logprobs") && logprobs.is_none() {
                logprobs = Some(boolean(&mut cursor)?);
            } else if key.is("top_logprobs") && top_logprobs.is_none() {
                let count = cursor.integer()?;
                if count > TOP_LOGPROBS {
                    return None;
                }
                top_logprobs = Some(count);
            } else {
                return None;
            }
            if cursor.take('}') {
                break;
            }
            cursor.require(',')?;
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
        })
    }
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
