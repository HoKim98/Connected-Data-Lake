//! Chat-completion JSON written directly into caller-provided storage.

use crate::consts::*;
use crate::sampling::Sample;
use alloc::{string::String, vec::Vec};
use core::fmt::{self, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finish {
    Length,
    Stop,
}

impl Finish {
    pub fn name(self) -> &'static str {
        match self {
            Self::Length => FINISH_LENGTH,
            Self::Stop => FINISH_STOP,
        }
    }
}

/// One assistant completion and its measured token counts.
pub struct Completion<'a> {
    pub id: &'a str,
    pub created: u64,
    pub model: &'a str,
    pub content: &'a str,
    pub finish: Finish,
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
}

/// Escapes a complete JSON string, including surrounding quotes.
/// Writer failure may leave a prefix in the caller's output.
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
        self.write_json_with_ids(output, None, None)
    }

    /// Include the exact tokenizer IDs when the caller requested them.
    pub fn write_json_with_ids(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
    ) -> fmt::Result {
        self.write_json_with_ids_and_cache(
            output, token_ids, prompt_token_ids, None,
        )
    }

    /// Report an observed reusable prompt prefix together with exact IDs.
    pub fn write_json_with_ids_and_cache(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        cached_prompt_tokens: Option<usize>,
    ) -> fmt::Result {
        self.write_json_with_sampling(output, token_ids, prompt_token_ids,
            cached_prompt_tokens, None, |_| None)
    }

    pub fn write_json_with_sampling(
        &self,
        output: &mut impl Write,
        token_ids: Option<&[usize]>,
        prompt_token_ids: Option<&[usize]>,
        cached_prompt_tokens: Option<usize>,
        samples: Option<&[Sample]>,
        piece: impl Fn(usize) -> Option<Vec<u8>>,
    ) -> fmt::Result {
        self.write_json_with_reasoning(output, token_ids, prompt_token_ids,
            cached_prompt_tokens, None, samples, piece)
    }

    /// Writes separated assistant reasoning and final text when requested.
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
        if cached_prompt_tokens.is_some_and(|cached| cached > self.prompt_tokens) {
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
        output.write_str(",\"tool_calls\":[]")?;
        output.write_str("},\"finish_reason\":")?;
        text(output, self.finish.name())?;
        if let Some(ids) = token_ids {
            output.write_str(",\"token_ids\":")?;
            write_ids(output, ids)?;
        }
        if let Some(samples) = samples {
            output.write_str(",\"logprobs\":{\"content\":[")?;
            for (index, sample) in samples.iter().enumerate() {
                if index != 0 { output.write_char(',')?; }
                write_probability(output, sample.token, sample.logprob, &piece)?;
                output.write_str(",\"top_logprobs\":[")?;
                for (index, &(token, probability)) in sample.top.iter().enumerate() {
                    if index != 0 { output.write_char(',')?; }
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
        write!(output,
            ",\"prompt_tokens_details\":{{\"cached_tokens\":{},\"audio_tokens\":0}}",
            cached_prompt_tokens.unwrap_or(0)
        )?;
        if reasoning.is_none_or(|value| value.is_empty()) {
            output.write_str(",\"completion_tokens_details\":{\"accepted_prediction_tokens\":0,\"audio_tokens\":0,\"reasoning_tokens\":0,\"rejected_prediction_tokens\":0}")?;
        }
        output.write_str("}}")
    }
}

fn write_probability(
    output: &mut impl Write,
    token: usize,
    logprob: f32,
    piece: &impl Fn(usize) -> Option<Vec<u8>>,
) -> fmt::Result {
    let bytes = piece(token).ok_or(fmt::Error)?;
    output.write_str("{\"token\":")?;
    text(output, &String::from_utf8_lossy(&bytes))?;
    let probability = if logprob.is_finite() { f64::from(logprob) } else { -9999.0 };
    write!(output, ",\"logprob\":{probability},\"bytes\":[")?;
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 { output.write_char(',')?; }
        write!(output, "{byte}")?;
    }
    output.write_char(']')
}

fn write_ids(output: &mut impl Write, ids: &[usize]) -> fmt::Result {
    output.write_char('[')?;
    for (index, id) in ids.iter().enumerate() {
        if index != 0 { output.write_char(',')?; }
        write!(output, "{id}")?;
    }
    output.write_char(']')
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::string::String;

    #[test]
    fn response_escapes_content_and_reports_exact_usage() {
        let completion = Completion {
            id: "chatcmpl-test",
            created: 42,
            model: "Qwen/Qwen3-0.6B",
            content: "한글\n\"\\\0",
            finish: Finish::Stop,
            prompt_tokens: 7,
            completion_tokens: 3,
        };
        let mut output = String::new();
        completion.write_json(&mut output).unwrap();
        assert_eq!(
            output,
            "{\"id\":\"chatcmpl-test\",\"object\":\"chat.completion\",\"created\":42,\"model\":\"Qwen/Qwen3-0.6B\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"한글\\n\\\"\\\\\\u0000\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3,\"total_tokens\":10}}"
        );
    }

    #[test]
    fn every_control_character_round_trips_through_the_json_reader() {
        for value in '\0'..JSON_CONTROL_LIMIT {
            let mut bytes = [0; 4];
            let source = value.encode_utf8(&mut bytes);
            let mut encoded = String::new();
            text(&mut encoded, source).unwrap();
            let mut cursor = dynmodel::json::Cursor::new(&encoded);
            assert!(cursor.text().unwrap().is(source));
            assert!(cursor.done());
        }
    }

    #[test]
    fn usage_overflow_preserves_output_and_writer_errors_propagate() {
        let mut completion = Completion {
            id: "x",
            created: 0,
            model: "m",
            content: "",
            finish: Finish::Length,
            prompt_tokens: usize::MAX,
            completion_tokens: 1,
        };
        let mut output = String::from("prefix");
        assert!(completion.write_json(&mut output).is_err());
        assert_eq!(output, "prefix");
        struct Full;
        impl Write for Full {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        completion.prompt_tokens = 0;
        assert!(completion.write_json(&mut Full).is_err());
    }
}
