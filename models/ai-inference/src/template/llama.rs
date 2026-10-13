//! The text conversation of the published Llama 3.1 chat template.

use alloc::string::String;
use core::convert::Infallible;

use super::{ChatMlReader, Template};
use crate::{
    error::Rejection,
    request::{Chat, Role},
    tokenizer::Tokenizer,
};

/// Llama 3.1's role headers and published default system preamble.
#[derive(Copy, Clone, Debug)]
pub struct Llama3;

impl Llama3 {
    fn header(prompt: &mut String, role: &str) {
        prompt.push_str("<|start_header_id|>");
        prompt.push_str(role);
        prompt.push_str("<|end_header_id|>\n\n");
    }
}

impl Template for Llama3 {
    type Grammar = Infallible;
    type Reader = ChatMlReader;

    const REASONING: bool = false;

    fn prompt<const MESSAGES: usize>(
        &self,
        request: &Chat<'_, MESSAGES>,
        _: u64,
    ) -> Result<String, Rejection> {
        let mut prompt = String::from("<|begin_of_text|>");
        let mut messages = request.messages.iter().flatten().peekable();
        Self::header(&mut prompt, "system");
        prompt.push_str("Cutting Knowledge Date: December 2023\nToday Date: 26 Jul 2024\n\n");
        if let Some(first) =
            messages.next_if(|message| message.role == Role::System)
        {
            let content: String = first.content.chars().collect();
            prompt.push_str(content.trim());
        }
        prompt.push_str("<|eot_id|>");
        let mut has_user = false;
        while let Some(message) = messages.next() {
            has_user |= message.role == Role::User;
            Self::header(&mut prompt, message.role.name());
            let content: String = message.content.chars().collect();
            prompt.push_str(content.trim());
            if !(request.continue_final_message
                && message.role == Role::Assistant
                && messages.peek().is_none())
            {
                prompt.push_str("<|eot_id|>");
            }
        }
        if !has_user {
            return Err(Rejection::EmptyConversation);
        }
        if request.add_generation_prompt {
            Self::header(&mut prompt, Role::Assistant.name());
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
