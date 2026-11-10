//! Source coordinates of the line notes: TEMPLATE = the published
//! `chat_template.jinja` of `furiosa-ai/Qwen2.5-0.5B-Instruct`, and in
//! furiosa-llm 2026.3.0 `furiosa_llm/`, CHAT = `server/chat_utils.py`,
//! OUTPUTS = `outputs.py` and PROTOCOL = `server/protocol.py`. The second
//! line of each note names where the call runs: `CPU` is the host, which
//! renders every prompt and reads every token.

//! The ChatML template: `<|im_start|>{role}\n{content}<|im_end|>\n` per
//! message, a system message first.

use alloc::string::String;
use core::convert::Infallible;

use crate::{
    consts::template::{CHATML_END, CHATML_START},
    error::Rejection,
    request::{Chat, Role},
    tokenizer::{Tokenizer, Utf8},
};

use super::{Reader, Template, Visible};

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
        // TEMPLATE:23 '<|im_start|>' + message.role + '\n' + …
        // CPU: the turn's opening control token text.
        prompt.push_str(CHATML_START);
        // TEMPLATE:23 message.role
        // CPU: the role name.
        prompt.push_str(role);
        // TEMPLATE:23 + '\n'
        // CPU: the line break after the role.
        prompt.push('\n');
        // TEMPLATE:23 + message.content
        // CPU: the decoded message text.
        prompt.extend(content);
        // TEMPLATE:23 + '<|im_end|>'
        // CPU: the turn's closing control token text.
        prompt.push_str(CHATML_END);
        // TEMPLATE:23 + '\n'
        // CPU: the line break after the turn.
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
        // CHAT:1417 result = tokenizer.apply_chat_template(
        // CPU: the empty prompt text.
        let mut prompt = String::new();
        // TEMPLATE:21 {%- for message in messages %}
        // CPU: the messages in request order.
        let mut messages = request.messages.iter().flatten().peekable();
        // TEMPLATE:15 {%- if messages[0]['role'] == 'system' %}
        // CPU: a leading system message taken out of the list.
        match messages.next_if(|message| message.role == Role::System) {
            // TEMPLATE:16 '<|im_start|>system\n' + messages[0]['content'] + …
            // CPU: the request's system turn.
            Some(first) => Self::message(
                &mut prompt,
                // TEMPLATE:16 '<|im_start|>system\n'
                // CPU: the system role name.
                Role::System.name(),
                // TEMPLATE:16 messages[0]['content']
                // CPU: the JSON-escaped text decoded.
                first.content.chars(),
            ),
            // TEMPLATE:18 '<|im_start|>system\nYou are Qwen, created by …
            // CPU: the default system turn.
            None => Self::message(
                &mut prompt,
                // TEMPLATE:18 '<|im_start|>system\n'
                // CPU: the system role name.
                Role::System.name(),
                // TEMPLATE:18 'You are Qwen, created by Alibaba Cloud. …'
                // CPU: the crate's default system text.
                self.system.chars(),
            ),
        }
        let mut has_user = false;
        // TEMPLATE:21 {%- for message in messages %}
        // CPU: each remaining message.
        while let Some(message) = messages.next() {
            match message.role {
                Role::User => has_user = true,
                Role::Assistant => {}
                Role::System | Role::Developer => {
                    // TEMPLATE:22 message.role == "system" past loop.first
                    // CPU: a later system or developer turn answers 400.
                    return Err(Rejection::UnsupportedConversation);
                }
            }
            // The final assistant message a request continues stays open.
            if request.continue_final_message
                && message.role == Role::Assistant
                // CHAT:1461 continue_final_message: bool = False
                // CPU: the last assistant turn checked for an open end.
                && messages.peek().is_none()
            {
                // TEMPLATE:23 '<|im_start|>' + message.role + '\n' + …
                // CPU: the open turn's control token text.
                prompt.push_str(CHATML_START);
                // TEMPLATE:23 message.role
                // CPU: the role name.
                prompt.push_str(message.role.name());
                // TEMPLATE:23 + '\n'
                // CPU: the line break after the role.
                prompt.push('\n');
                // TEMPLATE:23 + message.content
                // CPU: the decoded text, its turn left open.
                prompt.extend(message.content.chars());
                continue;
            }
            // TEMPLATE:23 '<|im_start|>' + message.role + … + '<|im_end|>'
            // CPU: one whole turn.
            Self::message(
                &mut prompt,
                // TEMPLATE:23 message.role
                // CPU: the role name.
                message.role.name(),
                // TEMPLATE:23 message.content
                // CPU: the JSON-escaped text decoded.
                message.content.chars(),
            );
        }
        if !has_user {
            // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
            // CPU: a conversation without a user turn answers 400.
            return Err(Rejection::EmptyConversation);
        }
        if request.add_generation_prompt {
            // TEMPLATE:52-53 {%- if add_generation_prompt %} '<|im_start|>…
            // CPU: the generation header's control token text.
            prompt.push_str(CHATML_START);
            // TEMPLATE:53 '<|im_start|>assistant\n'
            // CPU: the assistant role name.
            prompt.push_str(Role::Assistant.name());
            // TEMPLATE:53 '<|im_start|>assistant\n'
            // CPU: the line break after the role.
            prompt.push('\n');
        }
        // CHAT:1425 return cast(str, result)
        // CPU: the rendered prompt text.
        Ok(prompt)
    }

    fn grammar(&self, _: &Tokenizer) -> Result<Option<Infallible>, Rejection> {
        // CHAT:1417-1423 apply_chat_template(…)  (an open vocabulary)
        // CPU: the generation without a grammar.
        Ok(None)
    }

    fn reader(&self, _: &Tokenizer) -> Option<ChatMlReader> {
        // OUTPUTS:339 decoders: list[StreamDecoder] = [
        // CPU: one stream decoder a generation.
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
        // CHAT:487 delta_text = output.text
        // CPU: the visible text of one token.
        Some(Visible {
            // OUTPUTS:501-535 def push_decode(self, token_ids)
            // CPU: the token's bytes until they close a UTF-8 text.
            content: self.content.push(tokenizer.piece(token)?)?,
            // PROTOCOL:927 reasoning: str | None = None
            // CPU: the empty reasoning of ChatML.
            reasoning: String::new(),
        })
    }

    fn finish(&mut self) -> Visible {
        Visible {
            // OUTPUTS:537-543 def flush(self) -> str
            // CPU: the bytes still held, decoded.
            content: self.content.finish(),
            // PROTOCOL:927 reasoning: str | None = None
            // CPU: the empty reasoning of ChatML.
            reasoning: String::new(),
        }
    }
}
