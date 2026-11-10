//! Bounded HTTP and WebSocket transport for the Rust web example runners.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::TcpStream,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
pub use serde_json as json;
use sha1::{Digest, Sha1};
use wasm_direct_core::primitive::{Primitive, U64Primitive};

use self::consts::WEBSOCKET_GUID;

mod consts;
pub mod demo;
pub mod workspace;

/// Builds an `InvalidData` error carrying `message`.
pub fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reads one HTTP header block, up to 8 KiB, through its blank line.
pub fn header(stream: &mut TcpStream) -> io::Result<String> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == 8192 {
            return Err(invalid("header exceeds 8 KiB"));
        }
        let mut b = [0];
        stream.read_exact(&mut b)?;
        bytes.push(b[0]);
    }
    String::from_utf8(bytes)
        .map_err(|_| invalid("HTTP header holds invalid UTF-8"))
}

/// One HTTP request line and its header fields.
pub struct Request {
    /// Request method; `None` names a method outside GET and POST.
    pub method: Option<Method>,
    /// Request target.
    pub route: String,
    /// Header fields keyed by their lowercase names.
    pub fields: BTreeMap<String, String>,
}

impl Request {
    /// Reads one request header from `stream`.
    pub fn read(stream: &mut TcpStream) -> io::Result<Self> {
        let text = header(stream)?;
        let mut lines = text.split("\r\n");
        let first: Vec<_> = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect();
        if first.len() != 3 || first[2] != "HTTP/1.1" {
            return Err(invalid("invalid HTTP request"));
        }
        let mut fields = BTreeMap::new();
        for line in lines.filter(|s| !s.is_empty()) {
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| invalid("invalid header"))?;
            if fields
                .insert(key.to_ascii_lowercase(), value.trim().into())
                .is_some()
            {
                return Err(invalid("duplicate header"));
            }
        }
        Ok(Self {
            method: Method::of(first[0]),
            route: first[1].into(),
            fields,
        })
    }

    /// Answers whether the request names this server as its host and
    /// origin.
    pub fn local(&self, stream: &TcpStream) -> bool {
        let host = stream
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default();
        self.fields.get("host") == Some(&host)
            && self
                .fields
                .get("origin")
                .is_none_or(|o| o == &format!("http://{host}"))
    }

    /// Answers the WebSocket upgrade of this request, with `protocol` as
    /// its subprotocol.
    pub fn upgrade(
        &self,
        stream: &mut TcpStream,
        protocol: Option<&str>,
    ) -> io::Result<()> {
        let has = |key: &str, token: &str| {
            self.fields.get(key).is_some_and(|v| {
                v.split(',').any(|x| x.trim().eq_ignore_ascii_case(token))
            })
        };
        let key = self
            .fields
            .get("sec-websocket-key")
            .ok_or_else(|| invalid("missing WebSocket key"))?;
        if self.method != Some(Method::Get)
            || !has("connection", "upgrade")
            || !has("upgrade", "websocket")
            || self.fields.get("sec-websocket-version").map(String::as_str)
                != Some("13")
            || STANDARD.decode(key).map(|b| b.len()).ok() != Some(16)
            || protocol.is_some_and(|p| !has("sec-websocket-protocol", p))
        {
            return Err(invalid("invalid WebSocket upgrade"));
        }
        let accept = accept(key);
        write!(
            stream,
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
        )?;
        if let Some(p) = protocol {
            write!(stream, "Sec-WebSocket-Protocol: {p}\r\n")?;
        }
        stream.write_all(b"\r\n")
    }
}

/// Answers the `Sec-WebSocket-Accept` value of the handshake key `key`.
fn accept(key: &str) -> String {
    STANDARD.encode(Sha1::digest(format!("{key}{WEBSOCKET_GUID}")))
}

/// Writes one complete HTTP response of `status` and `kind` carrying
/// `data`.
pub fn respond(
    stream: &mut TcpStream,
    status: u16,
    kind: &str,
    data: &[u8],
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} Response\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        data.len()
    )?;
    stream.write_all(data)
}

/// Serves the static asset the request names from `root` when `names`
/// lists it, and answers whether it did.
pub fn asset(
    stream: &mut TcpStream,
    request: &Request,
    root: &std::path::Path,
    names: &[&str],
) -> io::Result<bool> {
    let route = if request.route == "/" {
        "index.html"
    } else {
        request.route.trim_start_matches('/')
    };
    if request.method != Some(Method::Get) || !names.contains(&route) {
        return Ok(false);
    }
    let data = std::fs::read(root.join(route))?;
    let kind = if route.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if route.ends_with(".css") {
        "text/css"
    } else {
        "text/javascript"
    };
    respond(stream, 200, kind, &data)?;
    Ok(true)
}

/// Writes one WebSocket frame of opcode `op`, masked on request.
pub fn send(
    stream: &mut TcpStream,
    op: u8,
    bytes: &[u8],
    masked: bool,
) -> io::Result<()> {
    let mask_bit = if masked { 128 } else { 0 };
    stream.write_all(&[128 | op])?;
    let length = bytes.len();
    if let Ok(n) = u8::try_from(length)
        && n < 126
    {
        stream.write_all(&[mask_bit | n])?;
    } else if let Ok(n) = u16::try_from(length) {
        stream.write_all(&[mask_bit | 126])?;
        stream.write_all(&n.to_be_bytes())?;
    } else {
        stream.write_all(&[mask_bit | 127])?;
        stream.write_all(&length.to_u64().to_be_bytes())?;
    }
    if masked {
        let mut mask = [0; 4];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut mask)?;
        stream.write_all(&mask)?;
        let data: Vec<_> = bytes
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        stream.write_all(&data)
    } else {
        stream.write_all(bytes)
    }
}

/// Reads one WebSocket message of at most `maximum` bytes, answering pings
/// on the way, and answers its opcode and payload.
pub fn receive(
    stream: &mut TcpStream,
    masked: bool,
    maximum: usize,
) -> io::Result<(u8, Vec<u8>)> {
    let mut result = Vec::new();
    let mut initial = None;
    loop {
        let mut h = [0; 2];
        stream.read_exact(&mut h)?;
        let op = h[0] & 15;
        let fin = h[0] & 128 != 0;
        if h[0] & 112 != 0 || (h[1] & 128 != 0) != masked {
            return Err(invalid("invalid WebSocket flags"));
        }
        let size = match h[1] & 127 {
            126 => {
                let mut b = [0; 2];
                stream.read_exact(&mut b)?;
                u64::from(u16::from_be_bytes(b))
            }
            127 => {
                let mut b = [0; 8];
                stream.read_exact(&mut b)?;
                u64::from_be_bytes(b)
            }
            n => u64::from(n),
        };
        if size > maximum.saturating_sub(result.len()).to_u64()
            || (op >= 8 && (!fin || size > 125))
        {
            return Err(invalid("invalid frame length"));
        }
        let mut mask = [0; 4];
        if masked {
            stream.read_exact(&mut mask)?;
        }
        let mut data = vec![0; size.to_usize_or_max()];
        stream.read_exact(&mut data)?;
        if masked {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        if op == 9 {
            send(stream, 10, &data, !masked)?;
            continue;
        }
        if op == 10 {
            continue;
        }
        if op == 8 {
            return Ok((op, data));
        }
        if (initial.is_none() && ![1, 2].contains(&op))
            || (initial.is_some() && op != 0)
        {
            return Err(invalid("invalid continuation"));
        }
        initial.get_or_insert(op);
        result.extend(data);
        if fin {
            return Ok((initial.unwrap(), result));
        }
    }
}

/// A WebSocket client connection.
pub struct Client {
    stream: TcpStream,
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for Client {
    /// Borrows the connected socket while this client retains ownership.
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.stream)
    }
}

impl Client {
    /// Connects to `address`, upgrading `route` with `protocol` as its
    /// subprotocol.
    pub fn connect(
        address: &str,
        route: &str,
        protocol: Option<&str>,
    ) -> io::Result<Self> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_nodelay(true)?;
        let mut nonce = [0; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let key = STANDARD.encode(nonce);
        write!(
            stream,
            "GET {route} HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
        )?;
        if let Some(p) = protocol {
            write!(stream, "Sec-WebSocket-Protocol: {p}\r\n")?;
        }
        stream.write_all(b"\r\n")?;
        let reply = header(&mut stream)?;
        let accept = accept(&key);
        let fields: BTreeMap<_, _> = reply
            .split("\r\n")
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.trim()))
            .collect();
        if !reply.starts_with("HTTP/1.1 101 ")
            || fields.get("sec-websocket-accept") != Some(&accept.as_str())
            || protocol.is_some_and(|p| {
                fields.get("sec-websocket-protocol") != Some(&p)
            })
        {
            return Err(invalid(
                "the WebSocket handshake reply lacks its 101 acceptance",
            ));
        }
        Ok(Self { stream })
    }

    /// Sends one binary message and answers the binary reply.
    pub fn exchange(&mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        send(&mut self.stream, 2, bytes, true)?;
        let (op, data) = receive(&mut self.stream, false, 1048608)?;
        if op != 2 {
            return Err(invalid("expected binary completion"));
        }
        Ok(data)
    }
}

impl Drop for Client {
    /// Runs the closing handshake: a close frame out and the peer's close
    /// frame back.
    fn drop(&mut self) {
        if send(&mut self.stream, 8, &1000u16.to_be_bytes(), true).is_ok() {
            if let Err(error) = receive(&mut self.stream, false, 125) {
                ::wasm_direct_core::tracing::warn!(
                    "failed to receive the closing frame: {error}"
                );
            }
        }
    }
}

/// A request method the web examples serve.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    /// The method of a request line token.
    pub fn of(text: &str) -> Option<Self> {
        match text {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            _ => None,
        }
    }

    /// The text of the method.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}
