//! The original modec JSON completion rule over incremental eDMA receives.

use alloc::{string::String, vec::Vec};

use serde_json::{Value, json};
use wasm_direct_core::{error::bail, result::Result};

use crate::consts::model::BODY_MAX;

#[derive(Default)]
pub struct JsonStream {
    pending: Vec<u8>,
    content: String,
    bytes: usize,
    chunks: usize,
}

impl JsonStream {
    /// Consume only new body bytes. A complete object ends generation even
    /// when the HTTP chunk, terminal model record, or connection is still open.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Option<Value>> {
        // Bound
        self.bytes = self.bytes.saturating_add(bytes.len());
        if self.bytes > BODY_MAX {
            bail!(InvalidData, "model stream exceeds capacity");
        }

        // Decode
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            self.pending.extend_from_slice(part);
            if part.last() != Some(&b'\n') {
                continue;
            }
            if self.pending.iter().all(u8::is_ascii_whitespace) {
                self.pending.clear();
                continue;
            }
            let chunk: Value = serde_json::from_slice(&self.pending)?;
            self.pending.clear();
            self.chunks += 1;
            if chunk.get("error").is_some() {
                bail!(InvalidData, "model stream failed: {}", chunk["error"]);
            }
            if let Some(text) = chunk["message"]["content"].as_str() {
                self.content.push_str(text);
            }
            let mut values = serde_json::Deserializer::from_str(&self.content)
                .into_iter::<Value>();
            match values.next() {
                Some(Ok(value)) => {
                    if !value.is_object() {
                        bail!(
                            InvalidData,
                            "structured model output must be a JSON object"
                        );
                    }
                    return Ok(Some(json!({
                        "done":true,
                        "done_reason":"client_json_complete",
                        "json_stream_complete":true,
                        "observed_chunks":self.chunks,
                        "message":{"content":&self.content[..values.byte_offset()]}
                    })));
                }
                Some(Err(error)) if !error.is_eof() => return Err(error.into()),
                _ => {}
            }
            if chunk["done"] == true {
                bail!(InvalidData, "model ended before a complete JSON object");
            }
        }
        Ok(None)
    }
}
