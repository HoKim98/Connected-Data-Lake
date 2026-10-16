//! Source coordinates of the line notes: APP = furiosa-llm 2026.3.0
//! `furiosa_llm/server/app.py` and PROTOCOL = `furiosa_llm/server/protocol.py`.
//! The second line of each note names where the call runs: `CPU` is the
//! host, which writes every error body.

//! JSON errors for unsuccessful inference requests.

use core::fmt::{self, Write};

use crate::{
    consts::{VALUE_NULL, serve::*},
    response::text,
};

/// One OpenAI error body.
pub struct Error<'a> {
    /// The human-readable message.
    pub message: &'a str,
    /// The OpenAI error type.
    pub kind: &'a str,
    /// The request field the error names.
    pub parameter: Option<&'a str>,
    /// The machine-readable error code.
    pub code: Option<&'a str>,
}

impl Error<'_> {
    /// Writes the `{"error": …}` body.
    pub fn write_json(&self, output: &mut impl Write) -> fmt::Result {
        // APP:205-207 content={"error": {"message": …
        // CPU: the body's opening and message key into the text.
        output.write_str("{\"error\":{\"message\":")?;
        // APP:207 "message": f"The model '{model_id}' …"
        // CPU: the message as a JSON string.
        text(output, self.message)?;
        // APP:208 "type": "invalid_request_error"
        // CPU: the type key.
        output.write_str(",\"type\":")?;
        // APP:208 "type": "invalid_request_error"
        // CPU: the error type as a JSON string.
        text(output, self.kind)?;
        for (field, value) in [("param", self.parameter), ("code", self.code)] {
            // APP:209-210 "param": "model", "code": "model_not_found"
            // CPU: the separator.
            output.write_char(',')?;
            // APP:209-210 "param", "code"
            // CPU: the key as a JSON string.
            text(output, field)?;
            // APP:209-210 "param": …
            // CPU: the key's colon.
            output.write_char(':')?;
            match value {
                // APP:209 "param": "model"
                // CPU: the value as a JSON string.
                Some(value) => text(output, value)?,
                // PROTOCOL:996 param: str | None = None
                // CPU: JSON null.
                None => output.write_str(VALUE_NULL)?,
            }
        }
        // APP:211-212 }}
        // CPU: the closing braces.
        output.write_str("}}")
    }
}

/// Why one request ends before its completion. Each rejection carries the
/// status code, the error family and the sentence it answers with, so every
/// failure answers as a value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The body outruns the read bound.
    Oversized,
    /// The body is outside the supported completion requests.
    Malformed,
    /// The body names a model other than the one this container serves.
    UnknownModel,
    /// The requested completion length outruns the generation capacity.
    LimitExceeded,
    /// This container is placing its checkpoint, or awaits host memory.
    CheckpointAbsent,
    /// The checkpoint disagrees with the decoder shape it publishes.
    CheckpointRejected,
    /// The body needs one user message.
    EmptyConversation,
    /// The body needs one prompt token.
    EmptyPrompt,
    /// The prompt names a token past the vocabulary.
    UnknownToken,
    /// The template takes a system message as the first message alone.
    UnsupportedConversation,
    /// The prompt holds text outside the vocabulary.
    UnencodablePrompt,
    /// The prompt and its bound outrun the context this guest serves.
    ContextExceeded,
    /// One decoding step failed.
    DecodeFailed,
}

impl Rejection {
    /// The status code this rejection answers with.
    pub const fn status(self) -> u16 {
        match self {
            Self::Malformed
            | Self::LimitExceeded
            | Self::EmptyConversation
            | Self::EmptyPrompt
            | Self::UnknownToken
            | Self::UnsupportedConversation
            | Self::UnencodablePrompt => BAD_REQUEST,
            Self::UnknownModel => NOT_FOUND,
            Self::Oversized | Self::ContextExceeded => TOO_LARGE,
            Self::CheckpointAbsent | Self::CheckpointRejected => UNAVAILABLE,
            Self::DecodeFailed => INTERNAL_ERROR,
        }
    }

    /// The error family this rejection belongs to.
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Oversized
            | Self::Malformed
            | Self::LimitExceeded
            | Self::EmptyConversation
            | Self::EmptyPrompt
            | Self::UnknownToken
            | Self::UnsupportedConversation
            | Self::UnencodablePrompt
            | Self::ContextExceeded => INVALID_REQUEST,
            Self::UnknownModel => MODEL_NOT_FOUND,
            Self::CheckpointAbsent | Self::CheckpointRejected => {
                SERVICE_UNAVAILABLE
            }
            Self::DecodeFailed => SERVER_ERROR,
        }
    }

    /// What this rejection states.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Oversized => SIZE_ERROR,
            Self::Malformed => REQUEST_ERROR,
            Self::UnknownModel => MODEL_ERROR,
            Self::LimitExceeded => LIMIT_ERROR,
            Self::CheckpointAbsent => {
                "The checkpoint placement is in progress or awaits host memory."
            }
            Self::CheckpointRejected => {
                "The checkpoint disagrees with the decoder shape it publishes."
            }
            Self::EmptyConversation => "The request needs one user message.",
            Self::EmptyPrompt => "The request needs one prompt token.",
            Self::UnknownToken => {
                "The prompt names a token past the vocabulary."
            }
            Self::UnsupportedConversation => {
                "The template takes a system message as the first message alone."
            }
            Self::UnencodablePrompt => {
                "The prompt holds text outside the vocabulary."
            }
            Self::ContextExceeded => {
                "The prompt and its bound outrun the served context."
            }
            Self::DecodeFailed => "A decoding step failed.",
        }
    }
}
