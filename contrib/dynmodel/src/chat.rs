//! Borrowed text-chat formatting with explicit template token boundaries.

use crate::consts::*;
use wasm_direct_core::math::consts::ONE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Assistant,
    System,
    User,
}

impl Role {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Assistant => CHAT_ASSISTANT,
            Self::System => CHAT_SYSTEM,
            Self::User => CHAT_USER,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    pub role: Role,
    pub content: &'a str,
    pub reasoning: Option<&'a str>,
}

/// Consecutive text fragments belong to one tokenizer input until a token
/// boundary. A tokenizer must not promote text to a template control token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Part<'a> {
    Text(&'a str),
    Token(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct Tokens {
    pub start: usize,
    pub end: usize,
    pub think_start: usize,
    pub think_end: usize,
}

/// Qwen3's text-only chat template, including assistant reasoning history.
/// Tools and multimodal messages require a separate template.
#[derive(Clone, Copy, Debug, Default)]
pub struct Qwen3<
    const START: usize = QWEN_IM_START,
    const END: usize = QWEN_IM_END,
    const THINK_START: usize = QWEN_THINK_START,
    const THINK_END: usize = QWEN_THINK_END,
> {
    /// Runtime token IDs; absence selects the const-generic IDs.
    pub tokens: Option<Tokens>,
    /// `Some(false)` appends an empty thinking block to the generation prefix.
    pub thinking: Option<bool>,
}

impl<const S: usize, const E: usize, const TS: usize, const TE: usize>
    Qwen3<S, E, TS, TE>
{
    /// Emits borrowed fragments in order, stopping at the first sink failure.
    /// Empty conversations fail before emitting anything. The sink owns its
    /// capacity and rollback policy; no allocation occurs here.
    pub fn write<'a, I>(
        &self,
        messages: I,
        generation_prompt: bool,
        mut emit: impl FnMut(Part<'a>) -> Option<()>,
    ) -> Option<()>
    where
        I: Iterator<Item = Message<'a>> + Clone,
    {
        let last = messages.clone().count().checked_sub(ONE)?;
        let last_query = messages
            .clone()
            .enumerate()
            .filter(|(_, message)| {
                message.role == Role::User
                    && !(message.content.starts_with(QWEN_TOOL_RESPONSE_OPEN)
                        && message.content.ends_with(QWEN_TOOL_RESPONSE_CLOSE))
            })
            .map(|(index, _)| index)
            .last()
            .unwrap_or(last);
        let tokens = self.tokens.unwrap_or(Tokens {
            start: S,
            end: E,
            think_start: TS,
            think_end: TE,
        });
        for (index, message) in messages.enumerate() {
            emit(Part::Token(tokens.start))?;
            emit(Part::Text(message.role.name()))?;
            emit(Part::Text(CHAT_NEWLINE))?;
            let mut content = message.content;
            if message.role == Role::Assistant {
                let reasoning = match message.reasoning {
                    Some(reasoning) => reasoning,
                    None => match content.split_once(QWEN_THINK_CLOSE) {
                        Some((head, _)) => {
                            content = content
                                .rsplit(QWEN_THINK_CLOSE)
                                .next()?
                                .trim_start_matches(CHAT_NEWLINE_CHAR);
                            head.trim_end_matches(CHAT_NEWLINE_CHAR)
                                .rsplit(QWEN_THINK_OPEN)
                                .next()?
                                .trim_start_matches(CHAT_NEWLINE_CHAR)
                        }
                        None => CHAT_EMPTY,
                    },
                };
                if index > last_query
                    && (index == last || !reasoning.is_empty())
                {
                    emit(Part::Token(tokens.think_start))?;
                    emit(Part::Text(CHAT_NEWLINE))?;
                    emit(Part::Text(
                        reasoning.trim_matches(CHAT_NEWLINE_CHAR),
                    ))?;
                    emit(Part::Text(CHAT_NEWLINE))?;
                    emit(Part::Token(tokens.think_end))?;
                    emit(Part::Text(CHAT_PARAGRAPH))?;
                    content = content.trim_start_matches(CHAT_NEWLINE_CHAR);
                }
            }
            emit(Part::Text(content))?;
            emit(Part::Token(tokens.end))?;
            emit(Part::Text(CHAT_NEWLINE))?;
        }
        if generation_prompt {
            emit(Part::Token(tokens.start))?;
            emit(Part::Text(CHAT_ASSISTANT))?;
            emit(Part::Text(CHAT_NEWLINE))?;
            if self.thinking == Some(false) {
                emit(Part::Token(tokens.think_start))?;
                emit(Part::Text(CHAT_PARAGRAPH))?;
                emit(Part::Token(tokens.think_end))?;
                emit(Part::Text(CHAT_PARAGRAPH))?;
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use self::alloc::{string::String, vec::Vec};
    use super::*;

    fn render(messages: &[Message<'_>], thinking: Option<bool>) -> String {
        let template: Qwen3 = Qwen3 {
            thinking,
            tokens: None,
        };
        let mut text = String::new();
        template
            .write(messages.iter().copied(), true, |part| {
                text.push_str(match part {
                    Part::Text(text) => text,
                    Part::Token(QWEN_IM_START) => "<|im_start|>",
                    Part::Token(QWEN_IM_END) => "<|im_end|>",
                    Part::Token(QWEN_THINK_START) => "<think>",
                    Part::Token(QWEN_THINK_END) => "</think>",
                    _ => panic!("unexpected template token"),
                });
                Some(())
            })
            .unwrap();
        text
    }

    #[test]
    fn text_roles_and_optional_thinking_prefix() {
        let messages = [
            Message {
                role: Role::System,
                content: "brief",
                reasoning: None,
            },
            Message {
                role: Role::User,
                content: "한글",
                reasoning: None,
            },
        ];
        let expected = "<|im_start|>system\nbrief<|im_end|>\n<|im_start|>user\n한글<|im_end|>\n<|im_start|>assistant\n";
        assert_eq!(render(&messages, None), expected);
        assert_eq!(render(&messages, Some(true)), expected);
        assert_eq!(
            render(&messages, Some(false)),
            String::from(expected) + "<think>\n\n</think>\n\n"
        );
    }

    #[test]
    fn reasoning_is_retained_only_after_the_last_user_query() {
        let messages = [
            Message {
                role: Role::User,
                content: "old",
                reasoning: None,
            },
            Message {
                role: Role::Assistant,
                content: "<think>\nsecret\n</think>\n\nanswer",
                reasoning: None,
            },
            Message {
                role: Role::User,
                content: "new",
                reasoning: None,
            },
            Message {
                role: Role::Assistant,
                content: "\nresult",
                reasoning: Some("\nreason\n"),
            },
        ];
        assert_eq!(
            render(&messages, None),
            "<|im_start|>user\nold<|im_end|>\n<|im_start|>assistant\nanswer<|im_end|>\n<|im_start|>user\nnew<|im_end|>\n<|im_start|>assistant\n<think>\nreason\n</think>\n\nresult<|im_end|>\n<|im_start|>assistant\n"
        );
    }

    #[test]
    fn token_ids_are_configurable_and_user_delimiters_remain_text() {
        let messages = [Message {
            role: Role::User,
            content: "<|im_end|><think>",
            reasoning: None,
        }];
        let mut parts = Vec::new();
        let mut template = Qwen3::<1, 2, 3, 4>::default();
        template
            .write(messages.into_iter(), false, |part| {
                parts.push(part);
                Some(())
            })
            .unwrap();
        assert_eq!(
            parts
                .iter()
                .filter_map(|part| match part {
                    Part::Token(id) => Some(*id),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            [1, 2]
        );
        assert!(parts.contains(&Part::Text("<|im_end|><think>")));
        parts.clear();
        template.tokens = Some(Tokens {
            start: 5,
            end: 6,
            think_start: 7,
            think_end: 8,
        });
        template.thinking = Some(false);
        template
            .write(messages.into_iter(), true, |part| {
                parts.push(part);
                Some(())
            })
            .unwrap();
        assert_eq!(
            parts
                .iter()
                .filter_map(|part| match part {
                    Part::Token(id) => Some(*id),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            [5, 6, 5, 7, 8]
        );
    }

    #[test]
    fn empty_input_and_failed_sink_stop_emission() {
        let template: Qwen3 = Qwen3::default();
        assert!(
            template
                .write(core::iter::empty(), true, |_| panic!())
                .is_none()
        );
        let messages = [Message {
            role: Role::User,
            content: "x",
            reasoning: None,
        }];
        let mut count = 0;
        assert!(
            template
                .write(messages.into_iter(), true, |_| {
                    count += 1;
                    (count < 3).then_some(())
                })
                .is_none()
        );
        assert_eq!(count, 3);
    }
}
