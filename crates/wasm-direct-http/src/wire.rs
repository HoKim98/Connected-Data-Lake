//! HTTP/1.1 wire framing for a caller-owned byte stream.

mod consts;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

use crate::HttpMethod;

use self::consts::{BODY_MAX, HEAD_MAX, MAX_HEADERS};

/// One request before it is written to a caller-owned stream.
pub struct HttpRequest<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

/// One complete response after transfer framing is removed.
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Builds one bounded HTTP/1.1 request for an arbitrary byte stream.
pub fn encode(request: HttpRequest<'_>) -> Result<Vec<u8>> {
    let method = request.method.parse::<HttpMethod>()?;
    if request.host.is_empty()
        || request.host.bytes().any(|byte| {
            byte <= b' ' || byte == 127 || byte == b'/' || byte == b'@'
        })
        || !request.path.starts_with('/')
        || request.path.bytes().any(|byte| byte <= b' ' || byte == 127)
        || request.body.len() > BODY_MAX
    {
        bail!(InvalidInput, "invalid HTTP target or body");
    }
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        method.as_str(),
        request.path,
        request.host,
        request.body.len(),
    );
    for (name, value) in request.headers {
        if name.is_empty()
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || b"!#$%&'*+-.^_`|~".contains(&byte)
            })
            || value
                .bytes()
                .any(|byte| (byte < b' ' && byte != b'\t') || byte == 127)
            || ["host", "connection", "content-length", "transfer-encoding"]
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
        {
            bail!(InvalidInput, "invalid HTTP request header");
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if head.len() > HEAD_MAX {
        bail!(InvalidInput, "HTTP request head exceeds capacity");
    }
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(request.body);
    Ok(bytes)
}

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
    Trailer,
}

/// Incrementally validates one HTTP/1.1 response on a caller-owned stream.
pub struct ResponseDecoder {
    body_limit: usize,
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
        Self::with_body_capacity(BODY_MAX)
    }

    // 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위
    // 주기로 버전을 확인해 무중단 롤아웃을 한다."
    pub const fn with_body_capacity(body_limit: usize) -> Self {
        Self {
            body_limit,
            bytes: Vec::new(),
            head: None,
            chunk: Chunk::Size,
            cursor: 0,
            decoded: Vec::new(),
            complete: false,
        }
    }

    /// Returns true when a complete framed response has arrived.
    pub fn push(&mut self, bytes: &[u8]) -> Result<bool> {
        if self.complete && !bytes.is_empty() {
            bail!(InvalidData, "HTTP response has trailing bytes");
        }
        let wire_limit =
            self.body_limit.saturating_mul(2).saturating_add(HEAD_MAX);
        if self.bytes.len().saturating_add(bytes.len()) > wire_limit {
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
            let head = parse_head(&self.bytes[..end + 4], self.body_limit)?;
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
                if self.bytes.len() - offset > self.body_limit {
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
                    self.cursor = end + 2;
                    self.chunk = if size == 0 {
                        Chunk::Trailer
                    } else {
                        Chunk::Data(size)
                    };
                }
                Chunk::Data(size) => {
                    let end = self
                        .cursor
                        .checked_add(size)
                        .ok_or(ErrorKind::InvalidData)?;
                    let framed =
                        end.checked_add(2).ok_or(ErrorKind::InvalidData)?;
                    if framed > self.bytes.len() {
                        return Ok(false);
                    }
                    if &self.bytes[end..framed] != b"\r\n"
                        || self.decoded.len().saturating_add(size)
                            > self.body_limit
                    {
                        bail!(InvalidData, "invalid HTTP chunk data");
                    }
                    self.decoded
                        .extend_from_slice(&self.bytes[self.cursor..end]);
                    self.cursor = framed;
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

fn parse_head(bytes: &[u8], body_limit: usize) -> Result<Head> {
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
        if length > body_limit {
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
