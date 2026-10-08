//! Streaming ERROR filter.

use std::io::{Read, Write};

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
    /// Starts with no pending record.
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

    /// Emits the last record when it lacks a line feed and contains
    /// `ERROR`.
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
/// `chunk` bytes at a time, and answers the byte sum of the copied records.
pub fn filter(
    mut input: impl Read,
    mut output: impl Write,
    chunk: usize,
) -> AppResult<u64> {
    if !(1..=1048576).contains(&chunk) {
        return Err("chunk size must be 1..1048576".into());
    }
    let mut buffer = vec![0; chunk];
    let mut filter = LineFilter::new();
    let mut checksum = 0u64;
    let mut emit = |line: &[u8]| {
        for byte in line {
            checksum = checksum.wrapping_add(u64::from(*byte));
        }
        output.write_all(line).map_err(|e| e.to_string())
    };
    loop {
        let n = input.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        filter.push(&buffer[..n], &mut emit)?;
    }
    filter.finish(&mut emit)?;
    output.flush().map_err(|e| e.to_string())?;
    Ok(checksum)
}
