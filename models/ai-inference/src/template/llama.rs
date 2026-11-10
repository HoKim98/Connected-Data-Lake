//! Source coordinates of the line notes: TEMPLATE = the published
//! `chat_template.jinja` of `furiosa-ai/Llama-3.1-8B-Instruct`, and in
//! furiosa-llm 2026.3.0 `furiosa_llm/`, CHAT = `server/chat_utils.py`,
//! OUTPUTS = `outputs.py` and PROTOCOL = `server/protocol.py`. The second
//! line of each note names where the call runs: `CPU` is the host, which
//! renders every prompt.

//! The text conversation of the published Llama 3.1 chat template.

use alloc::string::String;
use core::convert::Infallible;

use crate::{
    error::Rejection,
    request::{Chat, Role},
    tokenizer::Tokenizer,
};

use super::{ChatMlReader, Template};

/// Llama 3.1's role headers and published default system preamble.
#[derive(Copy, Clone, Debug)]
pub struct Llama3;

impl Llama3 {
    fn header(prompt: &mut String, role: &str) {
        // TEMPLATE:68 '<|start_header_id|>' + message['role'] + …
        // CPU: the header's opening control token text.
        prompt.push_str("<|start_header_id|>");
        // TEMPLATE:68 message['role']
        // CPU: the role name.
        prompt.push_str(role);
        // TEMPLATE:68 '<|end_header_id|>\n\n'
        // CPU: the header's closing control token text.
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
        // TEMPLATE:1 {{- bos_token }}
        // CPU: the prompt opens with <|begin_of_text|>.
        let mut prompt = String::from("<|begin_of_text|>");
        // TEMPLATE:66 {%- for message in messages %}
        // CPU: the messages in request order.
        let mut messages = request.messages.iter().flatten().peekable();
        // TEMPLATE:24 "<|start_header_id|>system<|end_header_id|>\n\n"
        // CPU: the system header.
        Self::header(&mut prompt, "system");
        // TEMPLATE:31-32 "Cutting Knowledge Date: …" + date_string
        // CPU: the published preamble with its date_string.
        prompt.push_str("Cutting Knowledge Date: December 2023\nToday Date: 26 Jul 2024\n\n");
        if let Some(first) =
            // TEMPLATE:16 {%- if messages[0]['role'] == 'system' %}
            // CPU: a leading system message taken out of the list.
            messages.next_if(|message| message.role == Role::System)
        {
            // TEMPLATE:17 messages[0]['content']
            // CPU: the JSON-escaped text decoded.
            let content: String = first.content.chars().collect();
            // TEMPLATE:17,42 system_message = …|trim; {{- system_message }}
            // CPU: the trimmed system text.
            prompt.push_str(content.trim());
        }
        // TEMPLATE:43 {{- "<|eot_id|>" }}
        // CPU: the system turn closed.
        prompt.push_str("<|eot_id|>");
        let mut has_user = false;
        // TEMPLATE:66 {%- for message in messages %}
        // CPU: each remaining message.
        while let Some(message) = messages.next() {
            has_user |= message.role == Role::User;
            // TEMPLATE:68 '<|start_header_id|>' + message['role'] + …
            // CPU: the message's role header.
            Self::header(&mut prompt, message.role.name());
            // TEMPLATE:68 message['content']
            // CPU: the JSON-escaped text decoded.
            let content: String = message.content.chars().collect();
            // TEMPLATE:68 message['content'] | trim
            // CPU: the trimmed message text.
            prompt.push_str(content.trim());
            if !(request.continue_final_message
                && message.role == Role::Assistant
                // CHAT:1417-1423 apply_chat_template(… continue_final_message)
                // CPU: the last assistant turn left open on request.
                && messages.peek().is_none())
            {
                // TEMPLATE:68 + '<|eot_id|>'
                // CPU: the turn closed.
                prompt.push_str("<|eot_id|>");
            }
        }
        if !has_user {
            // PROTOCOL:305 messages: list[ChatCompletionMessageParam]
            // CPU: a conversation without a user turn answers 400.
            return Err(Rejection::EmptyConversation);
        }
        if request.add_generation_prompt {
            // TEMPLATE:107-108 {%- if add_generation_prompt %} …
            // CPU: the assistant header that opens the generation.
            Self::header(&mut prompt, Role::Assistant.name());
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
