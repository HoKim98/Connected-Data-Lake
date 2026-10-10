//! Server-sent events carrying chat-completion deltas ([`Chunk`]) and text
//! completion pieces ([`TextChunk`]).

use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::{
    consts::*,
    response::{Finish, TextLogprobs, text, write_ids},
};

/// One `text_completion` stream event: the text one generated token adds,
/// or the closing piece and its finish reason.
pub struct TextChunk<'a> {
    /// The completion id.
    pub id: &'a str,
    /// The creation time in seconds since the Unix epoch.
    pub created: u64,
    /// The served model name.
    pub model: &'a str,
    /// The text this event adds.
    pub text: &'a str,
    /// The finish reason the closing event carries.
    pub finish: Option<Finish>,
}

impl TextChunk<'_> {
    /// Writes one complete SSE event with the requested token ids, prompt
    /// token ids and log-probability report. Finish with
    /// `consts::SSE_DONE` after the closing event.
    pub fn write_event(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        logprobs: Option<TextLogprobs<'_>>,
        piece: impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        output.write_str(SSE_DATA)?;
        output.write_str("{\"id\":")?;
        text(output, self.id)?;
        output.write_str(",\"object\":")?;
        text(output, OBJECT_TEXT_COMPLETION)?;
        write!(output, ",\"created\":{},\"model\":", self.created)?;
        text(output, self.model)?;
        output.write_str(",\"choices\":[{\"index\":0,\"text\":")?;
        text(output, self.text)?;
        output.write_str(",\"logprobs\":")?;
        match logprobs {
            Some(logprobs) => logprobs.write_json(output, &piece)?,
            None => output.write_str(VALUE_NULL)?,
        }
        output.write_str(",\"finish_reason\":")?;
        match self.finish {
            Some(finish) => text(output, finish.name())?,
            None => output.write_str(VALUE_NULL)?,
        }
        if let Some(ids) = token_ids {
            output.write_str(",\"token_ids\":")?;
            write_ids(output, ids)?;
        }
        output.write_str("}]")?;
        if let Some(ids) = prompt_token_ids {
            output.write_str(",\"prompt_token_ids\":")?;
            write_ids(output, ids)?;
        }
        output.write_char('}')?;
        output.write_str(SSE_END)
    }
}

/// One ordered stream update. A finish update carries an empty delta.
pub enum Delta<'a> {
    /// The assistant role.
    Role,
    /// The assistant role and an empty content.
    RoleWithEmptyContent,
    /// A content piece.
    Content(&'a str),
    /// A reasoning piece.
    Reasoning(&'a str),
    /// The finish reason.
    Finish(Finish),
    /// An empty content and the finish reason.
    FinishWithEmptyContent(Finish),
}

/// One `chat.completion.chunk` event.
pub struct Chunk<'a> {
    /// The completion id.
    pub id: &'a str,
    /// The creation time in seconds since the Unix epoch.
    pub created: u64,
    /// The served model name.
    pub model: &'a str,
    /// The update this chunk carries.
    pub delta: Delta<'a>,
}

impl Chunk<'_> {
    /// Writes one complete SSE event. Content newlines are JSON-escaped and
    /// stay inside the event. Finish with `consts::SSE_DONE` after the
    /// final chunk. A writer failure leaves the prefix written so far in
    /// caller storage.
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
            Delta::FinishWithEmptyContent(_) => {
                output.write_str("\"content\":\"\"")?
            }
        }
        output.write_char('}')?;
        if token_ids.is_some() || prompt_token_ids.is_some() {
            output.write_str(",\"logprobs\":null")?;
        }
        output.write_str(",\"finish_reason\":")?;
        match self.delta {
            Delta::Finish(reason) | Delta::FinishWithEmptyContent(reason) => {
                text(output, reason.name())?
            }
            _ => output.write_str(VALUE_NULL)?,
        }
        if let Some(ids) = token_ids {
            output.write_str(",\"token_ids\":")?;
            write_ids(output, ids)?;
        } else if prompt_token_ids.is_some() {
            output.write_str(",\"token_ids\":null")?;
        }
        output.write_str("}]")?;
        if let Some(ids) = prompt_token_ids {
            output.write_str(",\"prompt_token_ids\":")?;
            write_ids(output, ids)?;
        }
        output.write_char('}')?;
        output.write_str(SSE_END)
    }
}
