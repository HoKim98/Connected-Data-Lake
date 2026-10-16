//! Source coordinates of the line notes: CHAT = furiosa-llm 2026.3.0
//! `furiosa_llm/server/chat_utils.py`. The second line of each note names
//! where the call runs: `CPU` is the host, which renders every prompt.

//! Decode borrowed JSON messages into caller-owned UTF-8 prompt storage.

use dynmodel::chat::{Message, Part, Qwen3, Role as ModelRole};
use wasm_direct_core::math::consts::ZERO;

use crate::request::{Chat, Role};

/// The model role of a request role; the developer role takes an explicit
/// application mapping.
fn role(role: Role) -> Option<ModelRole> {
    match role {
        // CHAT:192 role: Required[str]  ("assistant")
        // CPU: the request role's template role.
        Role::Assistant => Some(ModelRole::Assistant),
        // CHAT:192 role: Required[str]  ("system")
        // CPU: the request role's template role.
        Role::System => Some(ModelRole::System),
        // CHAT:192 role: Required[str]  ("user")
        // CPU: the request role's template role.
        Role::User => Some(ModelRole::User),
        Role::Developer => None,
    }
}

/// Emits Qwen3's generation prompt for a supported text-chat request.
/// Storage holds decoded message text and takes arrays and runtime slices.
/// Capacity and role checks precede writes and callbacks. The template's sink
/// failure policy applies after decoding. Developer roles take an explicit
/// application mapping to a supported model role.
pub fn qwen3<
    'a,
    const CAPACITY: usize,
    const START: usize,
    const END: usize,
    const THINK_START: usize,
    const THINK_END: usize,
>(
    request: &Chat<'_, CAPACITY>,
    template: &Qwen3<START, END, THINK_START, THINK_END>,
    storage: &'a mut [u8],
    emit: impl FnMut(Part<'a>) -> Option<()>,
) -> Option<()> {
    let mut bytes = ZERO;
    // CHAT:1258 for msg in messages:
    // CPU: each message of the request in order.
    for message in request.messages.iter().flatten() {
        // CHAT:1192 role = message["role"]
        // CPU: the role's template mapping, checked first.
        role(message.role)?;
        // CHAT:1193 content = message.get("content")
        // CPU: the JSON-escaped text decoded a character at a time.
        for character in message.content.chars() {
            // CHAT:1198 [ChatCompletionContentPartTextParam(text=content)]
            // CPU: the decoded UTF-8 length summed with overflow checked.
            bytes = bytes.checked_add(character.len_utf8())?;
        }
    }
    // CHAT:1257-1258 conversation = []; for msg in messages:
    // CPU: the storage capacity and an empty conversation checked.
    if bytes > storage.len() || request.messages.iter().all(Option::is_none) {
        return None;
    }
    let mut messages = [None; CAPACITY];
    let mut remaining = storage;
    for (slot, message) in
        // CHAT:1258 for msg in messages:
        // CPU: each message beside its conversation slot.
        messages.iter_mut().zip(request.messages.iter().flatten())
    {
        let mut offset = ZERO;
        // CHAT:1198 text=content
        // CPU: the JSON-escaped text decoded a character at a time.
        for character in message.content.chars() {
            // CHAT:1198 text=content
            // CPU: each character written as UTF-8 into the storage.
            offset += character.encode_utf8(&mut remaining[offset..]).len();
        }
        let (content, tail) =
            // CHAT:1198 text=content
            // CPU: the written bytes split off the remaining storage.
            core::mem::take(&mut remaining).split_at_mut(offset);
        remaining = tail;
        // CHAT:1272 conversation.extend(sub_messages)
        // CPU: one conversation message over the decoded text.
        *slot = Some(Message {
            // CHAT:1192 role = message["role"]
            // CPU: the role's template mapping.
            role: role(message.role)?,
            // CHAT:1198 text=content
            // CPU: the written bytes read as str.
            content: core::str::from_utf8(content).ok()?,
            reasoning: None,
        });
    }
    // CHAT:1417-1423 tokenizer.apply_chat_template(…, tokenize=False)
    // CPU: the Qwen chat template renders the prompt parts.
    template.write(messages.into_iter().flatten(), true, emit)
}
