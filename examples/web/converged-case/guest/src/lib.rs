//! Streaming ERROR filter.

#![no_std]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::primitive::U64Primitive;

use self::consts::MAX_LINE_BYTES;

mod consts;

/// Result of a filter step, failing with a message.
type AppResult<T> = Result<T, String>;

/// Keeps the bytes of a record until its line feed arrives.
struct LineFilter {
    /// Bytes of the record in progress.
    pending: Vec<u8>,
}

impl LineFilter {
    /// Starts with an empty pending record.
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    /// Adds `bytes` and emits every completed record containing `ERROR`.
    fn push(
        &mut self,
        bytes: &[u8],
        mut emit: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<()> {
        self.pending.extend_from_slice(bytes);
        if self.pending.len() > MAX_LINE_BYTES && !self.pending.contains(&b'\n')
        {
            return Err(format!("line exceeds {MAX_LINE_BYTES} bytes"));
        }
        let mut consumed = 0usize;
        for (index, byte) in self.pending.iter().enumerate() {
            if *byte == b'\n' {
                let line = &self.pending[consumed..=index];
                if line.len() > MAX_LINE_BYTES {
                    return Err(format!(
                        "completed line exceeds {MAX_LINE_BYTES} bytes"
                    ));
                }
                if contains_literal(line, b"ERROR") {
                    emit(line)?;
                }
                consumed = index + 1;
            }
        }
        if consumed > 0 {
            self.pending.drain(..consumed);
        }
        if self.pending.len() > MAX_LINE_BYTES {
            return Err(format!("line exceeds {MAX_LINE_BYTES} bytes"));
        }
        Ok(())
    }

    /// Emits the last record, closed by the end of the input, when it
    /// contains `ERROR`.
    fn finish(
        mut self,
        mut emit: impl FnMut(&[u8]) -> AppResult<()>,
    ) -> AppResult<()> {
        if !self.pending.is_empty() && contains_literal(&self.pending, b"ERROR")
        {
            emit(&self.pending)?;
        }
        self.pending.clear();
        Ok(())
    }
}

/// Answers whether `haystack` contains `needle`.
fn contains_literal(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Copies every record of `input` containing `ERROR` to `output`, reading
/// `chunk` bytes at a time, and answers the bytes it copied.
pub fn filter(
    input: &[u8],
    output: &mut Vec<u8>,
    chunk: usize,
) -> AppResult<u64> {
    if !(1..=1048576).contains(&chunk) {
        return Err("chunk size must be 1..1048576".into());
    }
    let mut filter = LineFilter::new();
    let mut copied = 0u64;
    let mut emit = |line: &[u8]| {
        copied += line.len().to_u64();
        output.extend_from_slice(line);
        Ok(())
    };
    for piece in input.chunks(chunk) {
        filter.push(piece, &mut emit)?;
    }
    filter.finish(&mut emit)?;
    Ok(copied)
}
