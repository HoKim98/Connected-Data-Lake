//! The ChatML template: `<|im_start|>{role}\n{content}<|im_end|>\n` per
//! message, a system message first.

use alloc::string::String;
use core::convert::Infallible;

use super::{Reader, Template, Visible};
use crate::{
    consts::template::{CHATML_END, CHATML_START},
    error::Rejection,
    request::{Chat, Role},
    tokenizer::{Tokenizer, Utf8},
};

/// The ChatML template with its default system message.
#[derive(Copy, Clone, Debug)]
pub struct ChatMl {
    /// The system message a conversation that opens with another role
    /// receives.
    pub system: &'static str,
}

impl ChatMl {
    /// Appends one message.
    fn message(
        prompt: &mut String,
        role: &str,
        content: impl Iterator<Item = char>,
    ) {
        prompt.push_str(CHATML_START);
        prompt.push_str(role);
        prompt.push('\n');
        prompt.extend(content);
        prompt.push_str(CHATML_END);
        prompt.push('\n');
    }
}

impl Template for ChatMl {
    type Grammar = Infallible;
    type Reader = ChatMlReader;

    const REASONING: bool = false;

    fn prompt<const MESSAGES: usize>(
        &self,
        request: &Chat<'_, MESSAGES>,
        _: u64,
    ) -> Result<String, Rejection> {
        let mut prompt = String::new();
        let mut messages = request.messages.iter().flatten().peekable();
        match messages.next_if(|message| message.role == Role::System) {
            Some(first) => Self::message(
                &mut prompt,
                Role::System.name(),
                first.content.chars(),
            ),
            None => Self::message(
                &mut prompt,
                Role::System.name(),
                self.system.chars(),
            ),
        }
        let mut has_user = false;
        while let Some(message) = messages.next() {
            match message.role {
                Role::User => has_user = true,
                Role::Assistant => {}
                Role::System | Role::Developer => {
                    return Err(Rejection::UnsupportedConversation);
                }
            }
            // The final assistant message a request continues stays open.
            if request.continue_final_message
                && message.role == Role::Assistant
                && messages.peek().is_none()
            {
                prompt.push_str(CHATML_START);
                prompt.push_str(message.role.name());
                prompt.push('\n');
                prompt.extend(message.content.chars());
                continue;
            }
            Self::message(
                &mut prompt,
                message.role.name(),
                message.content.chars(),
            );
        }
        if !has_user {
            return Err(Rejection::EmptyConversation);
        }
        if request.add_generation_prompt {
            prompt.push_str(CHATML_START);
            prompt.push_str(Role::Assistant.name());
            prompt.push('\n');
        }
        Ok(prompt)
    }

    fn grammar(&self, _: &Tokenizer) -> Result<Option<Infallible>, Rejection> {
        Ok(None)
    }

    fn reader(&self, _: &Tokenizer) -> Option<ChatMlReader> {
        Some(ChatMlReader::default())
    }
}

/// Every generated token's bytes as answer text.
#[derive(Default)]
pub struct ChatMlReader {
    content: Utf8,
}

impl Reader for ChatMlReader {
    fn push(&mut self, tokenizer: &Tokenizer, token: usize) -> Option<Visible> {
        Some(Visible {
            content: self.content.push(tokenizer.piece(token)?)?,
            reasoning: String::new(),
        })
    }

    fn finish(&mut self) -> Visible {
        Visible {
            content: self.content.finish(),
            reasoning: String::new(),
        }
    }
}
