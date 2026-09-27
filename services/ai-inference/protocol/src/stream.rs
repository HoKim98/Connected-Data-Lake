//! Server-sent events carrying chat-completion deltas.

use crate::{
    consts::*,
    response::{Finish, text},
};
use core::fmt::{self, Write};

/// One ordered stream update. A finish update carries an empty delta.
pub enum Delta<'a> {
    Role,
    RoleWithEmptyContent,
    Content(&'a str),
    Reasoning(&'a str),
    Finish(Finish),
    FinishWithEmptyContent(Finish),
}

pub struct Chunk<'a> {
    pub id: &'a str,
    pub created: u64,
    pub model: &'a str,
    pub delta: Delta<'a>,
}

impl Chunk<'_> {
    /// Writes one complete SSE event. Content newlines are JSON-escaped and
    /// cannot terminate the event. Finish with `consts::SSE_DONE` after the
    /// final chunk. Writer failure may leave a prefix in caller storage.
    pub fn write_event(&self, output: &mut impl Write) -> fmt::Result {
        self.write_event_with_ids(output, None, None)
    }

    /// Writes optional raw model IDs into the same choice as the delta.
    pub fn write_event_with_ids(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
    ) -> fmt::Result {
        output.write_str(SSE_DATA)?;
        output.write_str("{\"id\":")?;
        text(output, self.id)?;
        output.write_str(",\"object\":")?;
        text(output, OBJECT_CHUNK)?;
        write!(output, ",\"created\":{},\"model\":", self.created)?;
        text(output, self.model)?;
        output.write_str(",\"choices\":[{\"index\":0,\"delta\":{")?;
        match &self.delta {
            Delta::Role => {
                output.write_str("\"role\":")?;
                text(output, ROLE_ASSISTANT)?;
            }
            Delta::RoleWithEmptyContent => {
                output.write_str("\"role\":")?;
                text(output, ROLE_ASSISTANT)?;
                output.write_str(",\"content\":\"\"")?;
            }
            Delta::Content(value) => {
                output.write_str("\"content\":")?;
                text(output, value)?;
            }
            Delta::Reasoning(value) => {
                output.write_str("\"reasoning\":")?;
                text(output, value)?;
            }
            Delta::Finish(_) => {}
            Delta::FinishWithEmptyContent(_) => output.write_str("\"content\":\"\"")?,
        }
        output.write_char('}')?;
        if token_ids.is_some() || prompt_token_ids.is_some() {
            output.write_str(",\"logprobs\":null")?;
        }
        output.write_str(",\"finish_reason\":")?;
        match self.delta {
            Delta::Finish(reason) => text(output, reason.name())?,
            Delta::FinishWithEmptyContent(reason) => text(output, reason.name())?,
            _ => output.write_str(VALUE_NULL)?,
        }
        if let Some(ids) = token_ids {
            output.write_str(",\"token_ids\":[")?;
            for (index, id) in ids.iter().enumerate() {
                if index > 0 {
                    output.write_char(',')?;
                }
                write!(output, "{id}")?;
            }
            output.write_char(']')?;
        } else if prompt_token_ids.is_some() {
            output.write_str(",\"token_ids\":null")?;
        }
        output.write_str("}]")?;
        if let Some(ids) = prompt_token_ids {
            output.write_str(",\"prompt_token_ids\":[")?;
            for (index, id) in ids.iter().enumerate() {
                if index > 0 {
                    output.write_char(',')?;
                }
                write!(output, "{id}")?;
            }
            output.write_char(']')?;
        }
        output.write_char('}')?;
        output.write_str(SSE_END)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::string::String;

    #[test]
    fn role_content_and_finish_events_keep_separate_boundaries() {
        let mut output = String::new();
        for delta in [
            Delta::Role,
            Delta::Content("한글\n\ndata: [DONE]"),
            Delta::Finish(Finish::Length),
        ] {
            Chunk {
                id: "chatcmpl-x",
                created: 12,
                model: "m",
                delta,
            }
            .write_event(&mut output)
            .unwrap();
        }
        output.write_str(SSE_DONE).unwrap();
        let mut events = output.split(SSE_END);
        assert_eq!(
            events.next(),
            Some(
                "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":12,\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"},\"finish_reason\":null}]}"
            )
        );
        assert!(
            events
                .next()
                .unwrap()
                .contains("\"content\":\"한글\\n\\ndata: [DONE]\"")
        );
        assert!(
            events
                .next()
                .unwrap()
                .contains("\"delta\":{},\"finish_reason\":\"length\"")
        );
        assert_eq!(events.next(), Some("data: [DONE]"));
        assert_eq!(events.next(), Some(""));
        assert_eq!(events.next(), None);
    }
}
