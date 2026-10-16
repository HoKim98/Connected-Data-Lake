//! Source coordinates of the line notes: furiosa-llm 2026.3.0
//! `furiosa_llm/server/`: CHAT = `serving_chat.py`, COMPLETIONS =
//! `serving_completions.py`, PROTOCOL = `protocol.py`. The second line of
//! each note names where the call runs: `CPU` is the host, which writes
//! every event.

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
        // COMPLETIONS:201 yield f"data: {response_json}\n\n"
        // CPU: the event's `data: ` prefix.
        output.write_str(SSE_DATA)?;
        // COMPLETIONS:186 CompletionStreamResponse(id=request_id
        // CPU: the id key.
        output.write_str("{\"id\":")?;
        // COMPLETIONS:186 id=request_id
        // CPU: the id as a JSON string.
        text(output, self.id)?;
        // PROTOCOL:851 object: str = "text_completion"
        // CPU: the object key.
        output.write_str(",\"object\":")?;
        // PROTOCOL:851 object: str = "text_completion"
        // CPU: the object name as a JSON string.
        text(output, OBJECT_TEXT_COMPLETION)?;
        // COMPLETIONS:187-188 created=created_time, model=self.model_name
        // CPU: the creation seconds and the model key.
        write!(output, ",\"created\":{},\"model\":", self.created)?;
        // COMPLETIONS:188 model=self.model_name
        // CPU: the model name as a JSON string.
        text(output, self.model)?;
        // COMPLETIONS:190-192 CompletionResponseStreamChoice(index=…, text=
        // CPU: the choice's index and text key.
        output.write_str(",\"choices\":[{\"index\":0,\"text\":")?;
        // COMPLETIONS:192 text=o.text
        // CPU: the text piece as a JSON string.
        text(output, self.text)?;
        // COMPLETIONS:193 logprobs=logprobs
        // CPU: the logprobs key.
        output.write_str(",\"logprobs\":")?;
        match logprobs {
            // COMPLETIONS:176-182 logprobs = self._create_completion_logprobs(
            // CPU: the host report of the token's log probabilities.
            Some(logprobs) => logprobs.write_json(output, &piece)?,
            // COMPLETIONS:184 logprobs = None
            // CPU: JSON null.
            None => output.write_str(VALUE_NULL)?,
        }
        // COMPLETIONS:194 finish_reason=o.finish_reason
        // CPU: the finish_reason key.
        output.write_str(",\"finish_reason\":")?;
        match self.finish {
            // COMPLETIONS:194 finish_reason=o.finish_reason
            // CPU: the reason as a JSON string.
            Some(finish) => text(output, finish.name())?,
            // PROTOCOL:842 finish_reason: str | None = None
            // CPU: JSON null.
            None => output.write_str(VALUE_NULL)?,
        }
        if let Some(ids) = token_ids {
            // COMPLETIONS:196 token_ids=o.token_ids if request.return_token_ids
            // CPU: the token_ids key.
            output.write_str(",\"token_ids\":")?;
            // COMPLETIONS:196 token_ids=o.token_ids
            // CPU: the ids as a JSON array.
            write_ids(output, ids)?;
        }
        // COMPLETIONS:197-198 )] closes the choices list
        // CPU: the choice and the list closed.
        output.write_str("}]")?;
        if let Some(ids) = prompt_token_ids {
            // COMPLETIONS:195 prompt_token_ids=prompt_token_ids_to_return
            // CPU: the prompt_token_ids key.
            output.write_str(",\"prompt_token_ids\":")?;
            // COMPLETIONS:170 prompt_token_ids_to_return = output.prompt_…
            // CPU: the prompt ids as a JSON array.
            write_ids(output, ids)?;
        }
        // COMPLETIONS:200 chunk.model_dump_json(exclude_unset=False)
        // CPU: the object closed.
        output.write_char('}')?;
        // COMPLETIONS:201 yield f"data: {response_json}\n\n"
        // CPU: the event's blank-line end.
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
        // CHAT:438 data = chunk.model_dump_json(exclude_unset=True)
        // CPU: the event without the id lists.
        self.write_event_with_ids(output, None, None)
    }

    /// Writes optional raw model IDs into the same choice as the delta.
    pub fn write_event_with_ids(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
    ) -> fmt::Result {
        // CHAT:439 yield f"data: {data}\n\n"
        // CPU: the event's `data: ` prefix.
        output.write_str(SSE_DATA)?;
        // CHAT:427 ChatCompletionStreamResponse(id=request_id
        // CPU: the id key.
        output.write_str("{\"id\":")?;
        // CHAT:428 id=request_id
        // CPU: the id as a JSON string.
        text(output, self.id)?;
        // CHAT:429 object=chunk_object_type
        // CPU: the object key.
        output.write_str(",\"object\":")?;
        // PROTOCOL:945 object: Literal["chat.completion.chunk"]
        // CPU: the object name as a JSON string.
        text(output, OBJECT_CHUNK)?;
        // CHAT:430,432 created=created_time, model=self.model_name
        // CPU: the creation seconds and the model key.
        write!(output, ",\"created\":{},\"model\":", self.created)?;
        // CHAT:432 model=self.model_name
        // CPU: the model name as a JSON string.
        text(output, self.model)?;
        // CHAT:417-418 ChatCompletionResponseStreamChoice(index=i, delta=
        // CPU: the choice's index and delta object opened.
        output.write_str(",\"choices\":[{\"index\":0,\"delta\":{")?;
        match &self.delta {
            Delta::Role => {
                // CHAT:419-420 DeltaMessage(role=role
                // CPU: the role key.
                output.write_str("\"role\":")?;
                // CHAT:415 role = self.get_chat_request_role(request)
                // CPU: "assistant" as a JSON string.
                text(output, ROLE_ASSISTANT)?;
            }
            Delta::RoleWithEmptyContent => {
                // CHAT:419-420 DeltaMessage(role=role
                // CPU: the role key.
                output.write_str("\"role\":")?;
                // CHAT:415 role = self.get_chat_request_role(request)
                // CPU: "assistant" as a JSON string.
                text(output, ROLE_ASSISTANT)?;
                // CHAT:421 content=""
                // CPU: the empty content.
                output.write_str(",\"content\":\"\"")?;
            }
            Delta::Content(value) => {
                // PROTOCOL:926 content: str | None = None
                // CPU: the content key.
                output.write_str("\"content\":")?;
                // PROTOCOL:926 content (the decoded delta_text)
                // CPU: the piece as a JSON string.
                text(output, value)?;
            }
            Delta::Reasoning(value) => {
                // PROTOCOL:927 reasoning: str | None = None
                // CPU: the reasoning key.
                output.write_str("\"reasoning\":")?;
                // PROTOCOL:927 reasoning (the parsed reasoning delta)
                // CPU: the piece as a JSON string.
                text(output, value)?;
            }
            Delta::Finish(_) => {}
            Delta::FinishWithEmptyContent(_) => {
                // PROTOCOL:926 content=""
                // CPU: the empty content of the finish chunk.
                output.write_str("\"content\":\"\"")?
            }
        }
        // CHAT:418-422 DeltaMessage(…) closes
        // CPU: the delta object closed.
        output.write_char('}')?;
        // CHAT:423 logprobs=None
        // CPU: the id request's presence checked.
        if token_ids.is_some() || prompt_token_ids.is_some() {
            // CHAT:423 logprobs=None
            // CPU: JSON null logprobs beside the id lists.
            output.write_str(",\"logprobs\":null")?;
        }
        // CHAT:774-779 finish_reason=( … output.finish_reason)
        // CPU: the finish_reason key.
        output.write_str(",\"finish_reason\":")?;
        match self.delta {
            Delta::Finish(reason) | Delta::FinishWithEmptyContent(reason) => {
                // CHAT:778 output.finish_reason
                // CPU: the reason as a JSON string.
                text(output, reason.name())?
            }
            // CHAT:424 finish_reason=None
            // CPU: JSON null.
            _ => output.write_str(VALUE_NULL)?,
        }
        if let Some(ids) = token_ids {
            // CHAT:780 token_ids=output.token_ids if request.return_token_ids
            // CPU: the token_ids key.
            output.write_str(",\"token_ids\":")?;
            // CHAT:780 token_ids=output.token_ids
            // CPU: the ids as a JSON array.
            write_ids(output, ids)?;
            // CHAT:425,433-435 token_ids=None beside prompt_token_ids
            // CPU: the prompt ids' presence checked.
        } else if prompt_token_ids.is_some() {
            // CHAT:425 token_ids=None
            // CPU: JSON null token_ids beside the prompt ids.
            output.write_str(",\"token_ids\":null")?;
        }
        // CHAT:431 choices=[choice_data]
        // CPU: the choice and the list closed.
        output.write_str("}]")?;
        if let Some(ids) = prompt_token_ids {
            // CHAT:433-435 prompt_token_ids=(res.prompt_token_ids …)
            // CPU: the prompt_token_ids key.
            output.write_str(",\"prompt_token_ids\":")?;
            // CHAT:434 res.prompt_token_ids
            // CPU: the prompt ids as a JSON array.
            write_ids(output, ids)?;
        }
        // CHAT:438 chunk.model_dump_json(exclude_unset=True)
        // CPU: the object closed.
        output.write_char('}')?;
        // CHAT:439 yield f"data: {data}\n\n"
        // CPU: the event's blank-line end.
        output.write_str(SSE_END)
    }
}
