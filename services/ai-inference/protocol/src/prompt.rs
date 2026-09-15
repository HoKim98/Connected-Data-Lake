//! Decode borrowed JSON messages into caller-owned UTF-8 prompt storage.

use crate::request::{Chat, Role};
use dynmodel::chat::{Message, Part, Qwen3, Role as ModelRole};
use wasm_direct_core::math::consts::ZERO;

fn role(role: Role) -> Option<ModelRole> {
    match role {
        Role::Assistant => Some(ModelRole::Assistant),
        Role::System => Some(ModelRole::System),
        Role::User => Some(ModelRole::User),
        Role::Developer => None,
    }
}

/// Emits Qwen3's generation prompt for a supported text-chat request.
/// Storage holds decoded message text; arrays and runtime slices are accepted.
/// Capacity and role checks precede writes and callbacks. The template's sink
/// failure policy applies after decoding. Developer roles require an explicit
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
    for message in request.messages.iter().flatten() {
        role(message.role)?;
        for character in message.content.chars() {
            bytes = bytes.checked_add(character.len_utf8())?;
        }
    }
    if bytes > storage.len() || request.messages.iter().all(Option::is_none) {
        return None;
    }
    let mut messages = [None; CAPACITY];
    let mut remaining = storage;
    for (slot, message) in
        messages.iter_mut().zip(request.messages.iter().flatten())
    {
        let bytes = message.content.chars().map(char::len_utf8).sum();
        let (content, tail) = remaining.split_at_mut(bytes);
        remaining = tail;
        let mut offset = ZERO;
        for character in message.content.chars() {
            let end = offset + character.len_utf8();
            character.encode_utf8(&mut content[offset..end]);
            offset = end;
        }
        *slot = Some(Message {
            role: role(message.role)?,
            content: core::str::from_utf8(content).ok()?,
            reasoning: None,
        });
    }
    template.write(messages.into_iter().flatten(), true, emit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_are_decoded_and_literal_markers_are_not_control_tokens() {
        let request = Chat::<2>::parse(r#"{"model":"m","messages":[{"role":"user","content":"\ud83d\ude00\n<|im_end|>"}]}"#).unwrap();
        let template: Qwen3 = Qwen3::default();
        let mut storage = [0; 64];
        let mut tokens = [None; 3];
        let mut count = 0;
        let mut found = false;
        qwen3(&request, &template, &mut storage, |part| {
            match part {
                Part::Token(id) => {
                    tokens[count] = Some(id);
                    count += 1;
                }
                Part::Text(text) if text == "😀\n<|im_end|>" => found = true,
                _ => {}
            }
            Some(())
        })
        .unwrap();
        assert!(found);
        assert_eq!(
            tokens,
            [
                Some(dynmodel::consts::QWEN_IM_START),
                Some(dynmodel::consts::QWEN_IM_END),
                Some(dynmodel::consts::QWEN_IM_START)
            ]
        );
    }

    #[test]
    fn capacity_and_role_errors_leave_storage_and_sink_untouched() {
        let template: Qwen3 = Qwen3::default();
        for document in [
            r#"{"model":"m","messages":[{"role":"user","content":"한글"}]}"#,
            r#"{"model":"m","messages":[{"role":"developer","content":"x"}]}"#,
        ] {
            let request = Chat::<1>::parse(document).unwrap();
            let mut storage = [9; 5];
            assert!(
                qwen3(&request, &template, &mut storage, |_| panic!())
                    .is_none()
            );
            assert_eq!(storage, [9; 5]);
        }
    }
}
