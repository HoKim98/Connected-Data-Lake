//! JSON errors for unsuccessful inference requests.

use crate::{consts::VALUE_NULL, response::text};
use core::fmt::{self, Write};

pub struct Error<'a> {
    pub message: &'a str,
    pub kind: &'a str,
    pub parameter: Option<&'a str>,
    pub code: Option<&'a str>,
}

impl Error<'_> {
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

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::string::String;

    #[test]
    fn nullable_metadata_and_escaped_message() {
        let mut output = String::new();
        Error {
            message: "bad \"model\"",
            kind: "invalid_request_error",
            parameter: Some("model"),
            code: None,
        }
        .write_json(&mut output)
        .unwrap();
        assert_eq!(
            output,
            r#"{"error":{"message":"bad \"model\"","type":"invalid_request_error","param":"model","code":null}}"#
        );
    }
}
