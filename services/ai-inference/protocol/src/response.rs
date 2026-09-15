//! Chat-completion JSON written directly into caller-provided storage.

use crate::consts::*;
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
        let total = self
            .prompt_tokens
            .checked_add(self.completion_tokens)
            .ok_or(fmt::Error)?;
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
        text(output, self.content)?;
        output.write_str("},\"finish_reason\":")?;
        text(output, self.finish.name())?;
        write!(
            output,
            "}}],\"usage\":{{\"prompt_tokens\":{},\"completion_tokens\":{},\"total_tokens\":{total}}}}}",
            self.prompt_tokens, self.completion_tokens
        )
    }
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
