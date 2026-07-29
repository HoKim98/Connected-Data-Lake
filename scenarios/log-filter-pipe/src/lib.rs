#![no_std]

extern crate alloc;

use alloc::{string::String, vec::Vec};

use bytes::Bytes;
use wasm_direct_core::{
    futures::{Stream, StreamExt, stream},
    result::Result,
};

/// A stateful line filter: keeps input lines containing `pattern`, emitting
/// each kept line with a trailing newline.
pub struct LineFilter {
    pattern: String,
    carry: Vec<u8>,
}

impl LineFilter {
    /// Creates a new filter for the given literal `pattern`.
    pub fn new(pattern: &str) -> Self {
        Self {
            pattern: pattern.into(),
            carry: Vec::new(),
        }
    }

    fn matches(&self, line: &[u8]) -> bool {
        let needle = self.pattern.as_bytes();
        needle.is_empty()
            || line.windows(needle.len()).any(|window| window == needle)
    }

    /// Feeds one input chunk, appending kept lines into `out`.
    pub fn feed(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        while let Some(pos) = input.iter().position(|&byte| byte == b'\n') {
            let (line, rest) = input.split_at(pos);
            input = &rest[1..];

            if self.carry.is_empty() {
                if self.matches(line) {
                    out.extend_from_slice(line);
                    out.push(b'\n');
                }
            } else {
                self.carry.extend_from_slice(line);
                if self.matches(&self.carry) {
                    out.extend_from_slice(&self.carry);
                    out.push(b'\n');
                }
                self.carry.clear();
            }
        }
        self.carry.extend_from_slice(input);
    }

    /// Flushes the final unterminated line, if any.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if !self.carry.is_empty() {
            if self.matches(&self.carry) {
                out.extend_from_slice(&self.carry);
                out.push(b'\n');
            }
            self.carry.clear();
        }
    }
}

/// Creates a log filtering pipeline.
pub fn build_pipeline<'a, S>(
    src: S,
    pattern: &str,
) -> impl Stream<Item = Result<Bytes>> + 'a
where
    S: Stream<Item = Result<Bytes>> + Unpin + 'a,
{
    struct State<S> {
        src: S,
        filter: LineFilter,
        done: bool,
    }

    let state = State {
        src,
        filter: LineFilter::new(pattern),
        done: false,
    };
    stream::unfold(state, |mut state| async move {
        loop {
            if state.done {
                return None;
            }
            match state.src.next().await {
                Some(Ok(chunk)) => {
                    let mut out = Vec::new();
                    state.filter.feed(&chunk, &mut out);
                    if out.is_empty() {
                        continue;
                    }
                    return Some((Ok(Bytes::from(out)), state));
                }
                Some(Err(error)) => {
                    state.done = true;
                    return Some((Err(error), state));
                }
                None => {
                    state.done = true;
                    let mut out = Vec::new();
                    state.filter.finish(&mut out);
                    if out.is_empty() {
                        return None;
                    }
                    return Some((Ok(Bytes::from(out)), state));
                }
            }
        }
    })
}
