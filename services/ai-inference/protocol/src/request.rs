//! Text-chat requests with const-capacity message storage and borrowed strings.

use crate::consts::*;
use dynmodel::json::{Cursor, Text};
use wasm_direct_core::math::consts::{ONE, ZERO};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Assistant,
    Developer,
    System,
    User,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Assistant => ROLE_ASSISTANT,
            Self::Developer => ROLE_DEVELOPER,
            Self::System => ROLE_SYSTEM,
            Self::User => ROLE_USER,
        }
    }

    fn parse(value: Text<'_>) -> Option<Self> {
        [Self::Assistant, Self::Developer, Self::System, Self::User]
            .into_iter()
            .find(|role| value.is(role.name()))
    }
}

/// Alternatives per token a chat request may ask for (`top_logprobs`).
pub const TOP_LOGPROBS: usize = 20;

#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    pub role: Role,
    pub content: Text<'a>,
}

impl<'a> Message<'a> {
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

#[derive(Debug)]
pub struct Chat<'a, const MESSAGES: usize> {
    pub model: Text<'a>,
    pub messages: [Option<Message<'a>>; MESSAGES],
    pub max_tokens: Option<usize>,
    pub stream: Option<bool>,
    pub reasoning_effort: Option<Text<'a>>,
    pub return_token_ids: bool,
    pub logprobs: bool,
    pub top_logprobs: usize,
}

impl<'a, const CAPACITY: usize> Chat<'a, CAPACITY> {
    /// Parses the supported text-chat fields. Unknown fields, duplicates,
    /// malformed strings, missing required fields and capacity overflow fail.
    /// No request defaults or model policy are applied during parsing.
    pub fn parse(document: &'a str) -> Option<Self> {
        Self::parse_with_options(document, false)
    }

    /// Parses the published GPT-OSS request fields while requiring a
    /// deterministic temperature for this decoder's argmax generation.
    pub fn parse_gpt_oss(document: &'a str) -> Option<Self> {
        Self::parse_with_options(document, true)
    }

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
                } else if cursor.literal(VALUE_TRUE) {
                    Some(true)
                } else if cursor.literal(VALUE_FALSE) {
                    Some(false)
                } else {
                    return None;
                });
            } else if gpt_oss
                && key.is(REASONING_EFFORT)
                && reasoning_effort.is_none()
            {
                let value = cursor.text()?;
                if !value.is("low") && !value.is("medium") && !value.is("high") {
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
                if count > TOP_LOGPROBS { return None; }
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

fn boolean(cursor: &mut Cursor<'_>) -> Option<bool> {
    if cursor.literal(VALUE_TRUE) { Some(true) }
    else if cursor.literal(VALUE_FALSE) { Some(false) }
    else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_escapes_borrowed_messages_and_optional_defaults() {
        let request = Chat::<4>::parse(r#"{"model":"Qwen/Qwen3-0.6B","messages":[{"role":"system","content":"brief"},{"content":"\ud83d\ude00 한글","role":"user"}],"max_completion_tokens":16,"stream":false}"#).unwrap();
        assert!(request.model.is("Qwen/Qwen3-0.6B"));
        assert!(request.messages[1].unwrap().content.is("😀 한글"));
        assert!(request.messages[2..].iter().all(Option::is_none));
        assert_eq!(request.max_tokens, Some(16));
        assert_eq!(request.stream, Some(false));
        let request = Chat::<1>::parse(r#"{"model":"m","messages":[{"role":"user","content":""}],"max_tokens":null,"stream":null}"#).unwrap();
        assert_eq!(request.max_tokens, None);
        assert_eq!(request.stream, None);
    }

    #[test]
    fn malformed_duplicate_missing_and_oversized_requests_fail() {
        for document in [
            r#"{"model":"m","messages":[]}"#,
            r#"{"model":"m","model":"n","messages":[{"role":"user","content":"x"}]}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x","content":"y"}]}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"\ud800"}]}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],"stream":trueX}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],"max_tokens":null,"max_tokens":2}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],"max_tokens":01}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"}],}"#,
            r#"{"messages":[{"role":"user","content":"x"}]}"#,
            r#"{"model":"m","messages":[{"role":"user","content":"x"},{"role":"user","content":"y"}]}"#,
        ] {
            assert!(Chat::<1>::parse(document).is_none(), "{document}");
        }
        assert!(
            Chat::<0>::parse(
                r#"{"model":"m","messages":[{"role":"user","content":"x"}]}"#
            )
            .is_none()
        );
    }
}
