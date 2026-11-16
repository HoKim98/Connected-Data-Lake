//! The decoded body size of one HTTP/1.1 response while it streams in, so a
//! bounded request stops reading as soon as the body passes its limit
//! (the running byte count of a `fetch` body reader).
//!
//! The meter reads the same bytes as the framing decoder beside it. It keeps
//! the parsed head so the request answers that head when the body passes the
//! limit; everything malformed stays with the decoder, which reports it.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use crate::consts::client::meter::{HEAD_MAX, LINE_MAX};

use super::Response;

/// How the body after the head is delimited.
#[derive(Copy, Clone)]
enum Framing {
    /// Every byte after the head is body (`content-length` or close).
    Raw,
    /// `transfer-encoding: chunked`: only chunk data counts.
    Chunked,
}

/// Position inside a chunked body.
enum Chunk {
    /// Reading a chunk size line.
    Size(Vec<u8>),
    /// This many data bytes remain in the chunk.
    Data(usize),
    /// This many bytes of the CRLF after the chunk data remain.
    End(usize),
    /// The stream holds its last chunk, or the framing is unusable.
    Done,
}

/// A parsed final response head.
struct Head {
    status: u16,
    headers: Vec<(String, String)>,
    framing: Framing,
}

/// Counts the decoded body of one response against a limit.
pub(super) struct Meter {
    limit: usize,
    pending: Vec<u8>,
    head: Option<Head>,
    body: usize,
    chunk: Chunk,
    unusable: bool,
}

/// Parses a final or interim head; `None` for bytes outside the decoder's
/// grammar.
fn parse(bytes: &[u8]) -> Option<Head> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.splitn(3, ' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let status = parts.next()?.parse::<u16>().ok()?;
    let mut headers = Vec::new();
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':')?;
        let name = name.to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "transfer-encoding" {
            chunked = value.eq_ignore_ascii_case("chunked");
        }
        headers.push((name, value));
    }
    let framing = if chunked && status != 204 && status != 304 {
        Framing::Chunked
    } else {
        Framing::Raw
    };
    Some(Head {
        status,
        headers,
        framing,
    })
}

impl Meter {
    /// A meter that answers once the decoded body grows past `limit` bytes.
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            limit,
            pending: Vec::new(),
            head: None,
            body: 0,
            chunk: Chunk::Size(Vec::new()),
            unusable: false,
        }
    }

    /// Counts `bytes`; answers the head with an empty body once the decoded
    /// body passes the limit.
    pub(super) fn push(&mut self, bytes: &[u8]) -> Option<Response> {
        if self.unusable {
            return None;
        }
        if self.head.is_some() {
            return self.count(bytes);
        }
        // The head ends in the new bytes or in the three before them
        let mut from = self.pending.len().saturating_sub(3);
        self.pending.extend_from_slice(bytes);
        loop {
            let Some(end) = self.pending[from..]
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            else {
                if self.pending.len() > HEAD_MAX {
                    self.unusable = true;
                    self.pending = Vec::new();
                }
                return None;
            };
            let rest = self.pending.split_off(from + end + 4);
            let bytes = core::mem::replace(&mut self.pending, rest);
            let Some(head) = parse(&bytes) else {
                self.unusable = true;
                self.pending = Vec::new();
                return None;
            };
            if (100..200).contains(&head.status) {
                from = 0;
                continue;
            }
            self.head = Some(head);
            let rest = core::mem::take(&mut self.pending);
            return self.count(&rest);
        }
    }

    /// Counts body bytes; answers the head with an empty body once the
    /// decoded body passes the limit.
    fn count(&mut self, bytes: &[u8]) -> Option<Response> {
        match self.head.as_ref()?.framing {
            Framing::Raw => self.body = self.body.saturating_add(bytes.len()),
            Framing::Chunked => self.chunks(bytes),
        }
        if self.body <= self.limit {
            return None;
        }
        let Head {
            status, headers, ..
        } = self.head.take()?;
        Some(Response {
            status,
            headers,
            body: Vec::new(),
        })
    }

    /// Counts the data bytes of a chunked body.
    fn chunks(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let next = match &mut self.chunk {
                Chunk::Size(line) => {
                    let Some(index) =
                        bytes.iter().position(|byte| *byte == b'\n')
                    else {
                        if line.len() < LINE_MAX {
                            line.extend_from_slice(bytes);
                        }
                        return;
                    };
                    line.extend_from_slice(&bytes[..index]);
                    bytes = &bytes[index + 1..];
                    let text = String::from_utf8_lossy(line);
                    let text = text.strip_suffix('\r').unwrap_or(&text);
                    let digits = text.split(';').next().unwrap_or(text).trim();
                    match usize::from_str_radix(digits, 16) {
                        Ok(0) | Err(_) => Chunk::Done,
                        Ok(size) => Chunk::Data(size),
                    }
                }
                Chunk::Data(size) => {
                    let taken = (*size).min(bytes.len());
                    self.body = self.body.saturating_add(taken);
                    bytes = &bytes[taken..];
                    if taken == *size {
                        Chunk::End(2)
                    } else {
                        Chunk::Data(*size - taken)
                    }
                }
                Chunk::End(left) => {
                    let taken = (*left).min(bytes.len());
                    bytes = &bytes[taken..];
                    if taken == *left {
                        Chunk::Size(Vec::new())
                    } else {
                        Chunk::End(*left - taken)
                    }
                }
                Chunk::Done => return,
            };
            self.chunk = next;
        }
    }
}
