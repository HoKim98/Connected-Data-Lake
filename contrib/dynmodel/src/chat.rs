//! Borrowed text-chat formatting with explicit template token boundaries.

use wasm_direct_core::math::consts::ONE;

use crate::consts::*;

/// The speaker of one chat message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// The model's own turn.
    Assistant,
    /// The instructions that frame the conversation.
    System,
    /// The person's turn.
    User,
}

impl Role {
    /// The role name the chat template writes.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Assistant => CHAT_ASSISTANT,
            Self::System => CHAT_SYSTEM,
            Self::User => CHAT_USER,
        }
    }
}

/// One chat message with optional assistant reasoning.
#[derive(Copy, Clone, Debug)]
pub struct Message<'a> {
    /// Who speaks.
    pub role: Role,

    /// What the message says.
    pub content: &'a str,

    /// The assistant's reasoning, when the message carries it apart from
    /// `content`.
    pub reasoning: Option<&'a str>,
}

/// Consecutive text fragments belong to one tokenizer input until a token
/// boundary. A tokenizer keeps text apart from the template control tokens.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Part<'a> {
    /// Text the tokenizer segments and encodes.
    Text(&'a str),
    /// A control token ID the tokenizer passes through.
    Token(usize),
}

/// Runtime IDs of the template control tokens.
#[derive(Copy, Clone, Debug)]
pub struct Tokens {
    /// The token that opens a message.
    pub start: usize,

    /// The token that closes a message.
    pub end: usize,

    /// The token that opens a reasoning block.
    pub think_start: usize,

    /// The token that closes a reasoning block.
    pub think_end: usize,
}

/// Qwen3's text-only chat template, including the assistant's earlier
/// reasoning. Tools and multimodal messages take a separate template.
#[derive(Copy, Clone, Debug, Default)]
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
    /// An empty conversation fails before the first emission. The sink owns
    /// its capacity and rollback policy; this writer stays allocation-free.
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
