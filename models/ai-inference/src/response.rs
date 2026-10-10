//! Chat-completion JSON written directly into caller-provided storage.

use alloc::{string::String, vec::Vec};
use core::fmt::{self, Write};

use crate::{consts::*, sampling::Sample};

/// Why a generation ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Finish {
    /// The completion reached its length limit.
    Length,
    /// The completion reached a stop token.
    Stop,
}

impl Finish {
    /// The OpenAI `finish_reason` spelling.
    pub fn name(self) -> &'static str {
        match self {
            Self::Length => FINISH_LENGTH,
            Self::Stop => FINISH_STOP,
        }
    }
}

/// One assistant completion and its measured token counts.
pub struct Completion<'a> {
    /// The completion id.
    pub id: &'a str,
    /// The creation time in seconds since the Unix epoch.
    pub created: u64,
    /// The served model name.
    pub model: &'a str,
    /// The completion text.
    pub content: &'a str,
    /// Why the generation ended.
    pub finish: Finish,
    /// The token count of the prompt.
    pub prompt_tokens: usize,
    /// The token count of the completion.
    pub completion_tokens: usize,
}

/// Escapes a complete JSON string, including surrounding quotes.
/// A writer failure leaves the prefix written so far in the caller's output.
pub fn text(output: &mut impl Write, value: &str) -> fmt::Result {
    output.write_char('"')?;
    for value in value.chars() {
        match value {
            '"' => output.write_str("\\\"")?,
            '\\' => output.write_str("\\\\")?,
            '\n' => output.write_str("\\n")?,
            '\r' => output.write_str("\\r")?,
            '\t' => output.write_str("\\t")?,
            value if value < JSON_CONTROL_LIMIT => {
                write!(output, "\\u{:04x}", u32::from(value))?
            }
            value => output.write_char(value)?,
        }
    }
    output.write_char('"')
}

impl Completion<'_> {
    /// Overflowing usage counts fail before writing any response bytes.
    pub fn write_json(&self, output: &mut impl Write) -> fmt::Result {
        self.write_json_with_sampling(output, None, None, None, None, |_| None)
    }

    /// Writes the completion with the requested token ids, the cached
    /// prompt prefix and the per-token log probabilities.
    pub fn write_json_with_sampling(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        cached_prompt_tokens: Option<usize>,
        samples: Option<&[Sample]>,
        piece: impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        self.write_json_with_reasoning(
            output,
            token_ids,
            prompt_token_ids,
            cached_prompt_tokens,
            None,
            samples,
            piece,
        )
    }

    /// Writes separated assistant reasoning and final text when requested.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one optional section of the OpenAI \
response body, and the callers name every section in place"
    )]
    pub fn write_json_with_reasoning(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        cached_prompt_tokens: Option<usize>,
        reasoning: Option<&str>,
        samples: Option<&[Sample]>,
        piece: impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        let total = self
            .prompt_tokens
            .checked_add(self.completion_tokens)
            .ok_or(fmt::Error)?;
        if cached_prompt_tokens
            .is_some_and(|cached| cached > self.prompt_tokens)
        {
            return Err(fmt::Error);
        }
        output.write_str("{\"id\":")?;
        text(output, self.id)?;
        output.write_str(",\"object\":")?;
        text(output, OBJECT_COMPLETION)?;
        write!(output, ",\"created\":{},\"model\":", self.created)?;
        text(output, self.model)?;
        output
            .write_str(",\"choices\":[{\"index\":0,\"message\":{\"role\":")?;
        text(output, ROLE_ASSISTANT)?;
        output.write_str(",\"content\":")?;
        if reasoning.is_some() && self.content.is_empty() {
            output.write_str(VALUE_NULL)?;
        } else {
            text(output, self.content)?;
        }
        output.write_str(",\"reasoning\":")?;
        match reasoning {
            Some(value) if !value.is_empty() => text(output, value)?,
            _ => output.write_str(VALUE_NULL)?,
        }
        output.write_str(",\"tool_calls\":[]},\"finish_reason\":")?;
        text(output, self.finish.name())?;
        if let Some(ids) = token_ids {
            output.write_str(",\"token_ids\":")?;
            write_ids(output, ids)?;
        }
        if let Some(samples) = samples {
            output.write_str(",\"logprobs\":{\"content\":[")?;
            for (index, sample) in samples.iter().enumerate() {
                if index != 0 {
                    output.write_char(',')?;
                }
                write_probability(
                    output,
                    sample.token,
                    sample.logprob,
                    &piece,
                )?;
                output.write_str(",\"top_logprobs\":[")?;
                for (index, &(token, probability)) in
                    sample.top.iter().enumerate()
                {
                    if index != 0 {
                        output.write_char(',')?;
                    }
                    write_probability(output, token, probability, &piece)?;
                    output.write_char('}')?;
                }
                output.write_str("]}")?;
            }
            output.write_str("]}")?;
        }
        output.write_str("}],\"prompt_logprobs\":null")?;
        if let Some(ids) = prompt_token_ids {
            output.write_str(",\"prompt_token_ids\":")?;
            write_ids(output, ids)?;
        }
        write!(
            output,
            ",\"usage\":{{\"prompt_tokens\":{},\"completion_tokens\":{},\"total_tokens\":{total}",
            self.prompt_tokens, self.completion_tokens
        )?;
        write!(
            output,
            ",\"prompt_tokens_details\":{{\"cached_tokens\":{},\"audio_tokens\":0}}",
            cached_prompt_tokens.unwrap_or(0)
        )?;
        if reasoning.is_none_or(|value| value.is_empty()) {
            output.write_str(",\"completion_tokens_details\":{\"accepted_prediction_tokens\":0,\"audio_tokens\":0,\"reasoning_tokens\":0,\"rejected_prediction_tokens\":0}")?;
        }
        output.write_str("}}")
    }
}

/// Writes one `logprobs` entry of `token`, its closing brace left to the
/// caller.
fn write_probability(
    output: &mut impl Write,
    token: usize,
    logprob: f32,
    piece: &impl Fn(usize) -> Option<Vec<u8>>,
) -> fmt::Result {
    let bytes = piece(token).ok_or(fmt::Error)?;
    output.write_str("{\"token\":")?;
    text(output, &String::from_utf8_lossy(&bytes))?;
    output.write_str(",\"logprob\":")?;
    write_logprob(output, logprob)?;
    output.write_str(",\"bytes\":")?;
    write_ids(output, bytes.as_slice())
}

/// Writes one log probability; a token of zero probability reports
/// [`LOGPROB_FLOOR`].
fn write_logprob(output: &mut impl Write, logprob: f32) -> fmt::Result {
    let probability = if logprob.is_finite() {
        f64::from(logprob)
    } else {
        LOGPROB_FLOOR
    };
    write!(output, "{probability}")
}

/// Writes the text of `token` as one JSON string.
fn write_piece(
    output: &mut impl Write,
    token: usize,
    piece: &impl Fn(usize) -> Option<Vec<u8>>,
) -> fmt::Result {
    let bytes = piece(token).ok_or(fmt::Error)?;
    text(output, &String::from_utf8_lossy(&bytes))
}

/// The log-probability report of text completion tokens: each token's
/// report and its offset into the completion text.
#[derive(Copy, Clone)]
pub struct TextLogprobs<'a> {
    /// The report of every token, in generation order.
    pub samples: &'a [Sample],
    /// The completion text offset of every token.
    pub offsets: &'a [usize],
}

impl TextLogprobs<'_> {
    /// Writes the `logprobs` object of a text completion choice: the text
    /// offsets, the log probabilities, the token texts and the ranked
    /// alternatives of every token.
    pub fn write_json(
        &self,
        output: &mut impl Write,
        piece: &impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        output.write_str("{\"text_offset\":")?;
        write_ids(output, self.offsets)?;
        output.write_str(",\"token_logprobs\":[")?;
        for (index, sample) in self.samples.iter().enumerate() {
            if index != 0 {
                output.write_char(',')?;
            }
            write_logprob(output, sample.logprob)?;
        }
        output.write_str("],\"tokens\":[")?;
        for (index, sample) in self.samples.iter().enumerate() {
            if index != 0 {
                output.write_char(',')?;
            }
            write_piece(output, sample.token, piece)?;
        }
        output.write_str("],\"top_logprobs\":[")?;
        for (index, sample) in self.samples.iter().enumerate() {
            if index != 0 {
                output.write_char(',')?;
            }
            output.write_char('{')?;
            for (rank, &(token, logprob)) in sample.top.iter().enumerate() {
                if rank != 0 {
                    output.write_char(',')?;
                }
                write_piece(output, token, piece)?;
                output.write_char(':')?;
                write_logprob(output, logprob)?;
            }
            output.write_char('}')?;
        }
        output.write_str("]}")
    }
}

/// One whole text completion and its measured token counts.
pub struct TextCompletion<'a> {
    /// The completion id.
    pub id: &'a str,
    /// The creation time in seconds since the Unix epoch.
    pub created: u64,
    /// The served model name.
    pub model: &'a str,
    /// The completion text.
    pub text: &'a str,
    /// Why the generation ended.
    pub finish: Finish,
    /// The token count of the prompt.
    pub prompt_tokens: usize,
    /// The token count of the completion.
    pub completion_tokens: usize,
}

impl TextCompletion<'_> {
    /// Writes the `text_completion` object with the requested token ids,
    /// prompt token ids and log-probability report. Overflowing usage
    /// counts fail before writing any response bytes.
    pub fn write_json(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        logprobs: Option<TextLogprobs<'_>>,
        piece: impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        let total = self
            .prompt_tokens
            .checked_add(self.completion_tokens)
            .ok_or(fmt::Error)?;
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
        text(output, self.finish.name())?;
        if let Some(ids) = token_ids {
            output.write_str(",\"token_ids\":")?;
            write_ids(output, ids)?;
        }
        output.write_str("}]")?;
        if let Some(ids) = prompt_token_ids {
            output.write_str(",\"prompt_token_ids\":")?;
            write_ids(output, ids)?;
        }
        write!(
            output,
            ",\"usage\":{{\"prompt_tokens\":{},\"completion_tokens\":{},\"total_tokens\":{total}}}}}",
            self.prompt_tokens, self.completion_tokens
        )
    }
}

/// Writes `ids`, token ids or bytes, as a JSON array.
pub(crate) fn write_ids(
    output: &mut impl Write,
    ids: &[impl fmt::Display],
) -> fmt::Result {
    output.write_char('[')?;
    for (index, id) in ids.iter().enumerate() {
        if index != 0 {
            output.write_char(',')?;
        }
        write!(output, "{id}")?;
    }
    output.write_char(']')
}
