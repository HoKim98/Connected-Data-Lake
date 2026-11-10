//! Streaming view of the existing wasm-direct HTTP response decoder.
//!
//! Copied from wasm-direct-http/src/wire.rs. Only the body view and partial
//! chunk delivery differ, so model JSON can complete before the peer closes.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_http::wire::HttpResponse;

const BODY_MAX: usize = 16 << 20;
const HEAD_MAX: usize = 64 << 10;
const WIRE_MAX: usize = BODY_MAX * 2 + HEAD_MAX;
const MAX_HEADERS: usize = 128;

#[derive(Copy, Clone)]
enum Framing {
    Length(usize),
    Chunked,
    Close,
}

struct Head {
    status: u16,
    headers: Vec<(String, String)>,
    offset: usize,
    framing: Framing,
}

#[derive(Copy, Clone)]
enum Chunk {
    Size,
    Data(usize),
    Delimiter,
    Trailer,
}

/// Incrementally validates one HTTP/1.1 response on a caller-owned stream.
pub struct ResponseDecoder {
    bytes: Vec<u8>,
    head: Option<Head>,
    chunk: Chunk,
    cursor: usize,
    decoded: Vec<u8>,
    complete: bool,
}

impl Default for ResponseDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponseDecoder {
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            head: None,
            chunk: Chunk::Size,
            cursor: 0,
            decoded: Vec::new(),
            complete: false,
        }
    }

    /// The final response head, once it has arrived.
    pub fn head(&self) -> Option<(u16, &[(String, String)])> {
        self.head
            .as_ref()
            .map(|head| (head.status, head.headers.as_slice()))
    }

    /// Body bytes received so far, without HTTP transfer framing.
    pub fn body(&self) -> &[u8] {
        match self.head.as_ref() {
            Some(head) if matches!(head.framing, Framing::Chunked) => {
                &self.decoded
            }
            Some(head) => &self.bytes[head.offset..],
            None => &[],
        }
    }

    /// Returns true when a complete framed response has arrived.
    pub fn push(&mut self, bytes: &[u8]) -> Result<bool> {
        if self.complete && !bytes.is_empty() {
            bail!(InvalidData, "HTTP response has trailing bytes");
        }
        if self.bytes.len().saturating_add(bytes.len()) > WIRE_MAX {
            bail!(InvalidData, "HTTP response exceeds capacity");
        }
        self.bytes.extend_from_slice(bytes);
        while self.head.is_none() {
            let Some(end) = self
                .bytes
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            else {
                if self.bytes.len() > HEAD_MAX {
                    bail!(InvalidData, "HTTP response head exceeds capacity");
                }
                return Ok(false);
            };
            if end + 4 > HEAD_MAX {
                bail!(InvalidData, "HTTP response head exceeds capacity");
            }
            let head = parse_head(&self.bytes[..end + 4])?;
            if (100..200).contains(&head.status) {
                if head.status == 101 {
                    bail!(Unsupported, "HTTP protocol upgrade is unsupported");
                }
                self.bytes.drain(..end + 4);
                continue;
            }
            self.cursor = end + 4;
            self.head = Some(Head {
                offset: self.cursor,
                ..head
            });
        }
        let head = self.head.as_ref().ok_or(ErrorKind::InvalidData)?;
        let (offset, framing) = (head.offset, head.framing);
        self.complete = match framing {
            Framing::Length(length) => {
                let body = self.bytes.len() - offset;
                if body > length {
                    bail!(InvalidData, "HTTP body exceeds content length");
                }
                body == length
            }
            Framing::Chunked => self.consume_chunks()?,
            Framing::Close => {
                if self.bytes.len() - offset > BODY_MAX {
                    bail!(InvalidData, "HTTP response body exceeds capacity");
                }
                false
            }
        };
        Ok(self.complete)
    }

    fn consume_chunks(&mut self) -> Result<bool> {
        loop {
            match self.chunk {
                Chunk::Size => {
                    let Some(end) = self.bytes[self.cursor..]
                        .windows(2)
                        .position(|window| window == b"\r\n")
                    else {
                        return Ok(false);
                    };
                    let end = self.cursor + end;
                    let line =
                        core::str::from_utf8(&self.bytes[self.cursor..end])
                            .map_err(|_| ErrorKind::InvalidData)?;
                    let digits = line.split(';').next().unwrap_or(line).trim();
                    let size = usize::from_str_radix(digits, 16)
                        .map_err(|_| ErrorKind::InvalidData)?;
                    if self.decoded.len().saturating_add(size) > BODY_MAX {
                        bail!(InvalidData, "HTTP chunk exceeds capacity");
                    }
                    self.cursor = end + 2;
                    self.chunk = if size == 0 {
                        Chunk::Trailer
                    } else {
                        Chunk::Data(size)
                    };
                }
                Chunk::Data(size) => {
                    let count = size.min(self.bytes.len() - self.cursor);
                    if count == 0 {
                        return Ok(false);
                    }
                    let end = self.cursor + count;
                    self.decoded
                        .extend_from_slice(&self.bytes[self.cursor..end]);
                    self.cursor = end;
                    self.chunk = if count == size {
                        Chunk::Delimiter
                    } else {
                        Chunk::Data(size - count)
                    };
                }
                Chunk::Delimiter => {
                    if self.bytes.len() - self.cursor < 2 {
                        return Ok(false);
                    }
                    if &self.bytes[self.cursor..self.cursor + 2] != b"\r\n" {
                        bail!(InvalidData, "invalid HTTP chunk data");
                    }
                    self.cursor += 2;
                    self.chunk = Chunk::Size;
                }
                Chunk::Trailer => {
                    let start = self.cursor;
                    let Some(end) = self.bytes[self.cursor..]
                        .windows(2)
                        .position(|window| window == b"\r\n")
                    else {
                        return Ok(false);
                    };
                    let end = self.cursor + end;
                    self.cursor = end + 2;
                    if end == start {
                        if self.cursor != self.bytes.len() {
                            bail!(
                                InvalidData,
                                "HTTP response has trailing bytes"
                            );
                        }
                        return Ok(true);
                    }
                }
            }
        }
    }

    /// Returns the framed response; `closed` allows close-delimited bodies.
    pub fn finish(self, closed: bool) -> Result<HttpResponse> {
        let head = self.head.ok_or(ErrorKind::UnexpectedEof)?;
        if !self.complete && !matches!(head.framing, Framing::Close) {
            bail!(UnexpectedEof, "HTTP response body is incomplete");
        }
        if matches!(head.framing, Framing::Close) && !closed {
            bail!(UnexpectedEof, "close-delimited HTTP body is incomplete");
        }
        let body = match head.framing {
            Framing::Length(length) => {
                self.bytes[head.offset..head.offset + length].to_vec()
            }
            Framing::Chunked => self.decoded,
            Framing::Close => self.bytes[head.offset..].to_vec(),
        };
        Ok(HttpResponse {
            status: head.status,
            headers: head.headers,
            body,
        })
    }
}

#[inline(never)]
fn empty_headers() -> [httparse::Header<'static>; MAX_HEADERS] {
    ::core::array::from_fn(|_| httparse::EMPTY_HEADER)
}

fn parse_head(bytes: &[u8]) -> Result<Head> {
    let mut headers_buf = empty_headers();
    let mut parsed = httparse::Response::new(&mut headers_buf);
    let complete = parsed.parse(bytes).map_err(|_| ErrorKind::InvalidData)?;
    if !matches!(complete, httparse::Status::Complete(length) if length == bytes.len())
    {
        bail!(InvalidData, "invalid HTTP response head");
    }
    let status = parsed.code.ok_or(ErrorKind::InvalidData)?;
    let mut headers = Vec::with_capacity(parsed.headers.len());
    let mut length = None;
    let mut transfer = None;
    for header in parsed.headers {
        let name = header.name.to_ascii_lowercase();
        let value = String::from_utf8_lossy(header.value).trim().to_string();
        if name == "content-length" {
            let parsed =
                value.parse::<usize>().map_err(|_| ErrorKind::InvalidData)?;
            if length.is_some_and(|previous| previous != parsed) {
                bail!(InvalidData, "conflicting HTTP content length");
            }
            length = Some(parsed);
        }
        if name == "transfer-encoding" {
            transfer = Some(value.clone());
        }
        headers.push((name, value));
    }
    let framing = if status == 204 || status == 304 {
        Framing::Length(0)
    } else if let Some(transfer) = transfer {
        if !transfer.eq_ignore_ascii_case("chunked") {
            bail!(Unsupported, "unsupported HTTP transfer encoding");
        }
        Framing::Chunked
    } else if let Some(length) = length {
        if length > BODY_MAX {
            bail!(InvalidData, "HTTP body exceeds capacity");
        }
        Framing::Length(length)
    } else {
        Framing::Close
    };
    Ok(Head {
        status,
        headers,
        offset: 0,
        framing,
    })
}
