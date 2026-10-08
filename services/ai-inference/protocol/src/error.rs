//! JSON errors for unsuccessful inference requests.

use core::fmt::{self, Write};

use crate::{consts::VALUE_NULL, response::text};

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
        output.write_str("{\"error\":{\"message\":")?;
        text(output, self.message)?;
        output.write_str(",\"type\":")?;
        text(output, self.kind)?;
        for (field, value) in [("param", self.parameter), ("code", self.code)] {
            output.write_char(',')?;
            text(output, field)?;
            output.write_char(':')?;
            match value {
                Some(value) => text(output, value)?,
                None => output.write_str(VALUE_NULL)?,
            }
        }
        output.write_str("}}")
    }
}
