//! Streaming ERROR filter from connectable-connected-experiment.
use std::io::{Read, Write};
type AppResult<T> = Result<T, String>;
const MAX_LINE_BYTES: usize = 64 * 1024 * 1024;
struct LineFilter {
    pending: Vec<u8>,
}

impl LineFilter {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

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

fn contains_literal(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_chunk_matches_independent_record_oracle() {
        let input=b"info\nERROR split\r\n\xffERROR binary\n\nerror lowercase\nERROR eof";
        let expected: Vec<_> = input
            .split_inclusive(|b| *b == b'\n')
            .filter(|line| line.windows(5).any(|s| s == b"ERROR"))
            .flatten()
            .copied()
            .collect();
        for chunk in [1, 2, 3, 4, 5, 7, 64, 65536] {
            let mut out = vec![];
            let sum = filter(&input[..], &mut out, chunk).unwrap();
            assert_eq!(out, expected);
            assert_eq!(sum, expected.iter().map(|b| u64::from(*b)).sum());
        }
        assert!(filter(&b""[..], Vec::new(), 0).is_err());
    }
}
