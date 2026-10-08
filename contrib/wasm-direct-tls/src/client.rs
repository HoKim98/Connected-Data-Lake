//! An https client on top of a TLS 1.2 or 1.3 session.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use base64::{Engine, engine::general_purpose::STANDARD};
use core::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};

use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail, error},
    fd::{AsRawFd, OwnedFd, RawFd},
    result::Result,
};
use wasm_direct_http::wire::{self, HttpRequest, ResponseDecoder};

use crate::{
    dns,
    handshake::{self, Session},
    record::{self, Protection},
};

mod lookup;
mod meter;

use self::meter::Meter;

/// One https request.
pub struct Request<'a> {
    /// The HTTP method.
    pub method: &'a str,
    /// The whole `https://host[:port]/path` target.
    pub url: &'a str,
    /// The headers the caller adds beyond the framing ones.
    pub headers: &'a [(&'a str, &'a str)],
    /// The request body.
    pub body: &'a [u8],
}

/// Embedded trust and optional client identity for one https request.
pub struct Credentials<'a> {
    /// PEM certificate authorities, or empty to use the system trust bundle.
    pub ca_pem: &'a [u8],
    /// PEM client certificate chain, or empty for server authentication only.
    pub client_cert_pem: &'a [u8],
    /// PEM RSA or EC private key, or empty with the certificate chain.
    pub client_key_pem: &'a [u8],
}

use crate::consts::client::{HALT_SLICE, PLAIN_PORT, PORT};
pub use wasm_direct_http::wire::HttpResponse as Response;

/// Fills a buffer with exactly the requested number of bytes.
pub async fn recv_exact(
    fd: RawFd,
    dst: &mut Vec<u8>,
    length: usize,
) -> Result<()> {
    while dst.len() < length {
        let count = u64::try_from(length - dst.len()).unwrap_or(u64::MAX);
        let read = builtins::socket::recv(fd, dst, count, false).await?;
        if read == 0 {
            bail!(UnexpectedEof, "the peer closed the connection");
        }
    }
    Ok(())
}

/// Writes a whole buffer.
pub async fn send_all(fd: RawFd, src: &[u8]) -> Result<()> {
    builtins::socket::send_exact(src, fd).await
}

/// A stop signal a request watches: when it is set, the request answers at
/// once and leaves the peer.
pub trait Halt {
    /// True once the request must end.
    fn halted(&self) -> bool;
    /// Resolves once the request must end.
    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>>;
}

/// A pair of functions acts as a halt: the first answers the flag, the
/// second waits for it.
impl<A, B> Halt for (A, B)
where
    A: Fn() -> bool,
    B: Fn() -> Pin<Box<dyn Future<Output = ()>>>,
{
    fn halted(&self) -> bool {
        (self.0)()
    }

    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        (self.1)()
    }
}

/// The first of a piece of work and a halt.
enum Raced<T, W> {
    /// The work ended with this value.
    Done(T),
    /// The halt comes first; the work returns unfinished.
    Halted(W),
}

/// Polls a piece of work and a halt; on a halt it hands the work back so
/// the caller forgets it instead of dropping it mid-operation.
struct Race<'h, W: Future + Unpin> {
    work: Option<W>,
    halt: Pin<Box<dyn Future<Output = ()> + 'h>>,
}

impl<W: Future + Unpin> Future for Race<'_, W> {
    type Output = Raced<W::Output, W>;

    fn poll(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(work) = this.work.as_mut()
            && let Poll::Ready(value) = Pin::new(work).poll(context)
        {
            this.work = None;
            return Poll::Ready(Raced::Done(value));
        }
        if this.halt.as_mut().poll(context).is_ready()
            && let Some(work) = this.work.take()
        {
            return Poll::Ready(Raced::Halted(work));
        }
        Poll::Pending
    }
}

/// Runs `work`, or answers `None` when `halt` comes first. Work the halt
/// overtakes is forgotten together with everything it owns (its receive
/// buffers, its pending host call), so every host completion lands in memory
/// the guest keeps reserved; the caller closes the socket of that work.
async fn settle<'a, T>(
    work: Pin<Box<dyn Future<Output = T> + 'a>>,
    halt: &dyn Halt,
) -> Option<T> {
    if halt.halted() {
        return None;
    }
    match (Race {
        work: Some(work),
        halt: halt.halting(),
    })
    .await
    {
        Raced::Done(value) => Some(value),
        Raced::Halted(work) => {
            core::mem::forget(work);
            None
        }
    }
}

/// Receives up to `count` bytes, or answers `Ok(None)` when `halt` ends the
/// read first; an empty chunk marks a closed connection. Each receive owns a
/// buffer of its own inside its future, so a receive the halt overtakes is
/// forgotten with that buffer.
async fn recv_some_halting(
    fd: RawFd,
    count: u64,
    halt: &dyn Halt,
) -> Result<Option<Vec<u8>>> {
    let receive = Box::pin(async move {
        let mut chunk = Vec::new();
        let read = builtins::socket::recv(fd, &mut chunk, count, false).await;
        read.map(|_| chunk)
    });
    match settle(receive, halt).await {
        Some(chunk) => chunk.map(Some),
        None => Ok(None),
    }
}

/// Fills a buffer with exactly the requested number of bytes, or answers
/// `Ok(false)` when `halt` ends the read first.
pub async fn recv_exact_halting(
    fd: RawFd,
    dst: &mut Vec<u8>,
    length: usize,
    halt: &dyn Halt,
) -> Result<bool> {
    while dst.len() < length {
        let count = u64::try_from(length - dst.len()).unwrap_or(u64::MAX);
        let Some(chunk) = recv_some_halting(fd, count, halt).await? else {
            return Ok(false);
        };
        if chunk.is_empty() {
            bail!(UnexpectedEof, "the peer closed the connection");
        }
        dst.extend_from_slice(&chunk);
    }
    Ok(true)
}

/// Opens a TCP connection, or answers `Ok(None)` when `halt` comes first. A
/// connect the halt overtakes is forgotten, and any descriptor it produces
/// stays with the host.
async fn connect_halting(
    address: SocketAddr,
    halt: &dyn Halt,
) -> Result<Option<OwnedFd>> {
    let connect = Box::pin(builtins::socket::connect_tcp(address));
    match settle(connect, halt).await {
        Some(socket) => socket.map(Some),
        None => Ok(None),
    }
}

/// Splits an `https` target into its host, port and path.
fn split_url(url: &str) -> Result<(&str, u16, &str)> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        error!(InvalidInput, "the target is not an https URL")
    })?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        bail!(InvalidInput, "the target carries credentials");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>().map_err(|_| {
                error!(InvalidInput, "the target has an unusable port")
            })?,
        ),
        None => (authority, PORT),
    };
    if host.is_empty() {
        bail!(InvalidInput, "the target has no host");
    }
    Ok((host, port, path))
}

async fn post_handshake(
    fd: RawFd,
    session: &mut Session,
    pending: &mut Vec<u8>,
    plaintext: &[u8],
) -> Result<()> {
    pending.extend_from_slice(plaintext);
    if session.server.is_tls12() {
        while pending.len() >= 4 {
            if pending[..4] != [0, 0, 0, 0] {
                let _ = session.client.send(fd, record::ALERT, &[2, 10]).await;
                bail!(
                    InvalidData,
                    "the TLS 1.2 peer sent an unexpected handshake message"
                );
            }
            pending.drain(..4);
            session.client.send(fd, record::ALERT, &[1, 100]).await?;
        }
        return Ok(());
    }
    if let Some(requested) = handshake::take_key_update(pending)? {
        session.server.update()?;
        if requested {
            session
                .client
                .send(fd, record::HANDSHAKE, &[24, 0, 0, 1, 0])
                .await?;
            session.client.update()?;
        }
    }
    Ok(())
}

/// Decodes HTTP bytes after the TLS record layer authenticates them.
async fn read_response(fd: RawFd, session: &mut Session) -> Result<Response> {
    let mut decoder = ResponseDecoder::new();
    let mut pending = Vec::new();
    loop {
        let (kind, plaintext) = match session.server.recv(fd).await {
            Ok(frame) => frame,
            Err(error) if *error.kind() == ErrorKind::UnexpectedEof => {
                return decoder.finish(true);
            }
            Err(error) => {
                if session.server.is_tls12()
                    && *error.kind() == ErrorKind::PermissionDenied
                {
                    let _ =
                        session.client.send(fd, record::ALERT, &[2, 20]).await;
                }
                return Err(error);
            }
        };
        match kind {
            record::APPLICATION => {
                if decoder.push(&plaintext)? {
                    return decoder.finish(false);
                }
            }
            record::HANDSHAKE => {
                post_handshake(fd, session, &mut pending, &plaintext).await?;
            }
            record::ALERT => return decoder.finish(true),
            _ => bail!(InvalidData, "the server sent an unusable record"),
        }
    }
}

/// Writes a message, splitting it into records the layer accepts.
async fn send_message(
    fd: RawFd,
    client: &mut Protection,
    message: &[u8],
) -> Result<()> {
    for fragment in message.chunks(record::PLAINTEXT_MAX - 256) {
        client.send(fd, record::APPLICATION, fragment).await?;
    }
    Ok(())
}

/// Runs one https request and returns the server's answer.
pub async fn request(request: Request<'_>) -> Result<Response> {
    request_inner(request, None, false).await
}

impl Request<'_> {
    /// Runs this request until the server answers or `halt` ends it
    /// (`Ok(None)`); see [`request_halting`].
    pub async fn halting(self, halt: &impl Halt) -> Result<Option<Response>> {
        request_halting(self, halt).await
    }

    /// Runs this request as [`Request::halting`] does and stops reading
    /// once the decoded body passes `limit` bytes; see [`request_bounded`].
    pub async fn bounded(
        self,
        halt: &impl Halt,
        limit: usize,
    ) -> Result<Option<(Response, bool)>> {
        request_bounded(self, halt, limit).await
    }

    /// Runs this request as [`Request::halting`] does, anchored in the
    /// authorities of `credentials` and presenting its client identity; see
    /// [`request_with_credentials`].
    pub async fn halting_with_credentials(
        self,
        credentials: &Credentials<'_>,
        halt: &impl Halt,
    ) -> Result<Option<Response>> {
        Ok(exchange_halting(self, Some(credentials), halt, None)
            .await?
            .map(|(response, _)| response))
    }
}

/// Builds the request head for a body of `length` bytes; the body travels
/// in its own records, so the peer alone bounds its size.
fn request_head(
    method: &str,
    authority: &str,
    path: &str,
    headers: &[(&str, &str)],
    length: usize,
) -> Result<Vec<u8>> {
    if method.is_empty()
        || !method.bytes().all(|byte| byte.is_ascii_uppercase())
        || authority.is_empty()
        || authority.bytes().any(|byte| {
            byte <= b' ' || byte == 127 || byte == b'/' || byte == b'@'
        })
        || !path.starts_with('/')
        || path.bytes().any(|byte| byte <= b' ' || byte == 127)
    {
        bail!(InvalidInput, "invalid HTTP target");
    }
    let mut head = String::new();
    head.push_str(method);
    head.push(' ');
    head.push_str(path);
    head.push_str(" HTTP/1.1\r\nHost: ");
    head.push_str(authority);
    head.push_str("\r\nConnection: close\r\nContent-Length: ");
    head.push_str(&format!("{length}"));
    head.push_str("\r\n");
    for (name, value) in headers {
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
    Ok(head.into_bytes())
}

/// The answer of a halting read: the response and whether its body passes
/// the limit (the body is then empty and the head is the received one).
type Bounded = Option<(Response, bool)>;

/// Decodes HTTP bytes as [`read_response`] does, checking `halt` between
/// record receives and selecting each stalled receive against it; with a
/// `limit` the read ends once the decoded body passes it.
async fn read_response_halting(
    fd: RawFd,
    session: &mut Session,
    halt: &dyn Halt,
    limit: Option<usize>,
) -> Result<Bounded> {
    let mut decoder = ResponseDecoder::new();
    let mut meter = limit.map(Meter::new);
    let mut pending = Vec::new();
    loop {
        if halt.halted() {
            return Ok(None);
        }
        let (kind, plaintext) =
            match session.server.recv_halting(fd, halt).await {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok(None),
                Err(error) if *error.kind() == ErrorKind::UnexpectedEof => {
                    return decoder
                        .finish(true)
                        .map(|response| Some((response, false)));
                }
                Err(error) => {
                    if session.server.is_tls12()
                        && *error.kind() == ErrorKind::PermissionDenied
                    {
                        let _ = session
                            .client
                            .send(fd, record::ALERT, &[2, 20])
                            .await;
                    }
                    return Err(error);
                }
            };
        match kind {
            record::APPLICATION => {
                if meter.as_mut().is_some_and(|meter| meter.push(&plaintext)) {
                    return Ok(meter.map(|meter| (meter.response(), true)));
                }
                if decoder.push(&plaintext)? {
                    return decoder
                        .finish(false)
                        .map(|response| Some((response, false)));
                }
            }
            record::HANDSHAKE => {
                post_handshake(fd, session, &mut pending, &plaintext).await?;
            }
            record::ALERT => {
                return decoder
                    .finish(true)
                    .map(|response| Some((response, false)));
            }
            _ => bail!(InvalidData, "the server sent an unusable record"),
        }
    }
}

/// Decodes a plaintext HTTP answer, selecting each stalled receive against
/// `halt`; with a `limit` the read ends once the decoded body passes it.
async fn read_plain_halting(
    fd: RawFd,
    halt: &dyn Halt,
    limit: Option<usize>,
) -> Result<Bounded> {
    let mut decoder = ResponseDecoder::new();
    let mut meter = limit.map(Meter::new);
    loop {
        let Some(chunk) = recv_some_halting(fd, 65_536, halt).await? else {
            return Ok(None);
        };
        if chunk.is_empty() {
            return decoder
                .finish(true)
                .map(|response| Some((response, false)));
        }
        if meter.as_mut().is_some_and(|meter| meter.push(&chunk)) {
            return Ok(meter.map(|meter| (meter.response(), true)));
        }
        if decoder.push(&chunk)? {
            return decoder
                .finish(false)
                .map(|response| Some((response, false)));
        }
    }
}

/// Splits an `https` or `http` target into its scheme (`true` for https),
/// host, port and path.
fn split_target(url: &str) -> Result<(bool, &str, u16, &str)> {
    if url.starts_with("https://") {
        let (host, port, path) = split_url(url)?;
        return Ok((true, host, port, path));
    }
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        error!(InvalidInput, "the target is not an http or https URL")
    })?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>().map_err(|_| {
                error!(InvalidInput, "the target has an unusable port")
            })?,
        ),
        None => (authority, PLAIN_PORT),
    };
    if host.is_empty() {
        bail!(InvalidInput, "the target has no host");
    }
    Ok((false, host, port, path))
}

/// Runs one request that ends early at a halt, anchored in the authorities
/// of `credentials` when it carries them. Every phase gives way to the halt:
/// name resolution, the TCP connect, the TLS handshake (forgotten whole with
/// its receive buffers), the body slices and each response receive. On a
/// halt the socket is closed explicitly and the answer is `Ok(None)`.
async fn exchange_halting(
    request: Request<'_>,
    credentials: Option<&Credentials<'_>>,
    halt: &dyn Halt,
    limit: Option<usize>,
) -> Result<Bounded> {
    let (secure, host, port, path) = split_target(request.url)?;
    let authority = if port == if secure { PORT } else { PLAIN_PORT } {
        String::from(host)
    } else {
        format!("{host}:{port}")
    };
    let head = request_head(
        request.method,
        &authority,
        path,
        request.headers,
        request.body.len(),
    )?;
    if halt.halted() {
        return Ok(None);
    }
    let address = if !secure && host.eq_ignore_ascii_case("localhost") {
        Ipv4Addr::LOCALHOST
    } else {
        match lookup::resolve(host, halt).await? {
            Some(address) => address,
            None => return Ok(None),
        }
    };
    if halt.halted() {
        return Ok(None);
    }
    let Some(socket) =
        connect_halting(SocketAddr::from((address, port)), halt).await?
    else {
        return Ok(None);
    };
    let fd = socket.as_raw_fd();
    let response = async {
        if !secure {
            send_all(fd, &head).await?;
            for slice in request.body.chunks(HALT_SLICE) {
                if halt.halted() {
                    return Ok(None);
                }
                send_all(fd, slice).await?;
            }
            return read_plain_halting(fd, halt, limit).await;
        }
        let Some(session) =
            settle(Box::pin(handshake::connect(fd, host, credentials)), halt)
                .await
        else {
            return Ok(None);
        };
        let mut session = session?;
        if halt.halted() {
            return Ok(None);
        }
        send_message(fd, &mut session.client, &head).await?;
        for slice in request.body.chunks(HALT_SLICE) {
            if halt.halted() {
                return Ok(None);
            }
            send_message(fd, &mut session.client, slice).await?;
        }
        read_response_halting(fd, &mut session, halt, limit).await
    }
    .await;
    let closed = socket.close().await;
    match response {
        Ok(None) => Ok(None),
        response => {
            let response = response?;
            closed?;
            Ok(response)
        }
    }
}

/// Runs one `https` (or plaintext `http`) request that ends early at a
/// halt; see [`exchange_halting`].
pub async fn request_halting(
    request: Request<'_>,
    halt: &dyn Halt,
) -> Result<Option<Response>> {
    Ok(exchange_halting(request, None, halt, None)
        .await?
        .map(|(response, _)| response))
}

/// Runs [`request_halting`] and stops reading once the decoded body passes
/// `limit` bytes: the answer is then the response head with an empty body
/// and `true`, and the rest of the body stays unread.
pub async fn request_bounded(
    request: Request<'_>,
    halt: &dyn Halt,
    limit: usize,
) -> Result<Option<(Response, bool)>> {
    exchange_halting(request, None, halt, Some(limit)).await
}

/// Runs one https request with a public IPv4 destination gate.
pub async fn request_public(request: Request<'_>) -> Result<Response> {
    request_inner(request, None, true).await
}

/// Runs one https request with explicit CA roots and an optional client key.
pub async fn request_with_credentials(
    request: Request<'_>,
    credentials: Credentials<'_>,
) -> Result<Response> {
    request_inner(request, Some(credentials), false).await
}

/// Sends a masked client control frame through the open TLS stream.
async fn websocket_control(
    fd: RawFd,
    client: &mut Protection,
    opcode: u8,
    payload: &[u8],
) -> Result<()> {
    let mut mask = [0u8; 4];
    builtins::clock::fill_random(&mut mask).await?;
    let mut frame = Vec::with_capacity(payload.len() + 6);
    frame.push(0x80 | opcode);
    let length = u8::try_from(payload.len())
        .ok()
        .filter(|length| *length <= 125)
        .ok_or_else(|| {
            error!(InvalidData, "WebSocket control payload exceeds 125 bytes")
        })?;
    frame.push(0x80 | length);
    frame.extend_from_slice(&mask);
    frame.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ mask[index % 4]),
    );
    send_message(fd, client, &frame).await
}

/// Reads a server WebSocket stream through the same authenticated TLS session.
pub async fn websocket_with_credentials(
    url: &str,
    headers: &[(&str, &str)],
    protocol: &str,
    credentials: Credentials<'_>,
    max_bytes: usize,
) -> Result<Vec<Vec<u8>>> {
    let (host, port, path) = split_url(url)?;
    let address = dns::resolve(host).await?;
    let socket =
        builtins::socket::connect_tcp(SocketAddr::from((address, port)))
            .await?;
    let fd = socket.as_raw_fd();
    let result = async {
        let mut session = handshake::connect(fd, host, Some(&credentials)).await?;
        let mut nonce = [0u8; 16];
        builtins::clock::fill_random(&mut nonce).await?;
        let key = STANDARD.encode(nonce);
        let authority = if port == PORT {
            String::from(host)
        } else {
            format!("{host}:{port}")
        };
        let mut request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Protocol: {protocol}\r\n"
        );
        for (name, value) in headers {
            if name.bytes().any(|byte| byte == b'\r' || byte == b'\n')
                || value.bytes().any(|byte| byte == b'\r' || byte == b'\n')
            {
                bail!(InvalidInput, "WebSocket header contains a line break");
            }
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        send_message(fd, &mut session.client, request.as_bytes()).await?;
        let mut stream = Vec::new();
        let mut pending = Vec::new();
        let mut upgraded = false;
        let mut frames = Vec::new();
        let mut fragments: Option<(u8, Vec<u8>)> = None;
        let mut total = 0usize;
        loop {
            if !upgraded && let Some(end) = stream.windows(4).position(|part| part == b"\r\n\r\n") {
                let head = core::str::from_utf8(&stream[..end]).map_err(|_| ErrorKind::InvalidData)?;
                if !head.starts_with("HTTP/1.1 101 ") && !head.starts_with("HTTP/1.0 101 ") {
                    bail!(ResourceBusy, "WebSocket upgrade status differs");
                }
                stream.drain(..end + 4);
                upgraded = true;
            }
            if upgraded {
                loop {
                    if stream.len() < 2 {
                        break;
                    }
                    let final_frame = stream[0] & 128 != 0;
                    let opcode = stream[0] & 15;
                    if stream[0] & 0x70 != 0 || stream[1] & 128 != 0 || !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10) {
                        bail!(InvalidData, "WebSocket server frame flags differ");
                    }
                    let control = opcode >= 8;
                    let mut length = usize::from(stream[1] & 127);
                    let mut offset = 2usize;
                    if length == 126 {
                        if stream.len() < 4 {
                            break;
                        }
                        length = usize::from(u16::from_be_bytes([stream[2], stream[3]]));
                        if length < 126 {
                            bail!(InvalidData, "WebSocket frame length differs");
                        }
                        offset = 4;
                    } else if length == 127 {
                        if stream.len() < 10 {
                            break;
                        }
                        if stream[2] & 128 != 0 {
                            bail!(InvalidData, "WebSocket frame length differs");
                        }
                        length = u64::from_be_bytes(stream[2..10].try_into().map_err(|_| ErrorKind::InvalidData)?)
                            .try_into()
                            .map_err(|_| ErrorKind::InvalidData)?;
                        if length < 65_536 {
                            bail!(InvalidData, "WebSocket frame length differs");
                        }
                        offset = 10;
                    }
                    if control && (!final_frame || length > 125) {
                        bail!(InvalidData, "WebSocket control frame differs");
                    }
                    if !control && (length > max_bytes || total.saturating_add(length) > max_bytes) {
                        bail!(ResourceBusy, "WebSocket output exceeds limit");
                    }
                    if stream.len() < offset.saturating_add(length) {
                        break;
                    }
                    let payload = stream[offset..offset + length].to_vec();
                    stream.drain(..offset + length);
                    match opcode {
                        8 => {
                            if length == 1 {
                                bail!(InvalidData, "WebSocket close payload differs");
                            }
                            if length >= 2 {
                                core::str::from_utf8(&payload[2..]).map_err(|_| ErrorKind::InvalidData)?;
                            }
                            websocket_control(fd, &mut session.client, 8, &payload).await?;
                            if fragments.is_some() {
                                bail!(UnexpectedEof, "WebSocket message ended within its fragments");
                            }
                            if length >= 2 {
                                let code = u16::from_be_bytes([payload[0], payload[1]]);
                                if code != 1000 && code != 1001 {
                                    bail!(ConnectionAborted, "WebSocket close status {code}");
                                }
                            }
                            return Ok(frames);
                        }
                        9 => websocket_control(fd, &mut session.client, 10, &payload).await?,
                        10 => (),
                        0 => {
                            let (kind, message) = fragments.as_mut().ok_or(ErrorKind::InvalidData)?;
                            message.extend_from_slice(&payload);
                            total += length;
                            if final_frame {
                                if *kind == 1 {
                                    core::str::from_utf8(message).map_err(|_| ErrorKind::InvalidData)?;
                                }
                                let (_, message) = fragments.take().ok_or(ErrorKind::InvalidData)?;
                                frames.push(message);
                            }
                        }
                        _ => {
                            if fragments.is_some() {
                                bail!(InvalidData, "WebSocket message fragments overlap");
                            }
                            total += length;
                            if final_frame {
                                if opcode == 1 {
                                    core::str::from_utf8(&payload).map_err(|_| ErrorKind::InvalidData)?;
                                }
                                frames.push(payload);
                            } else {
                                fragments = Some((opcode, payload));
                            }
                        }
                    }
                }
            }
            if stream.len() > max_bytes.saturating_add(65_536) {
                bail!(ResourceBusy, "WebSocket stream exceeds limit");
            }
            let (kind, plaintext) = match session.server.recv(fd).await {
                Ok(frame) => frame,
                Err(error)
                    if *error.kind() == ErrorKind::UnexpectedEof
                        && upgraded
                        && fragments.is_none()
                        && stream.is_empty() =>
                {
                    return Ok(frames);
                }
                Err(error) => {
                    if session.server.is_tls12() && *error.kind() == ErrorKind::PermissionDenied {
                        let _ = session.client.send(fd, record::ALERT, &[2, 20]).await;
                    }
                    return Err(error);
                }
            };
            match kind {
                record::APPLICATION => stream.extend_from_slice(&plaintext),
                record::ALERT if upgraded => {
                    if fragments.is_some() || !stream.is_empty() {
                        bail!(UnexpectedEof, "WebSocket stream ended within a message");
                    }
                    return Ok(frames);
                }
                record::HANDSHAKE => {
                    post_handshake(fd, &mut session, &mut pending, &plaintext).await?;
                }
                _ => bail!(InvalidData, "WebSocket TLS record differs"),
            }
        }
    }
    .await;
    let closed = socket.close().await;
    let frames = result?;
    closed?;
    Ok(frames)
}

fn public_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    a != 0
        && a != 10
        && a != 127
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 169 && b == 254)
        && !(a == 172 && (16..=31).contains(&b))
        && !(a == 192 && b == 0 && c == 0)
        && !(a == 192 && b == 0 && c == 2)
        && !(a == 192 && b == 88 && c == 99)
        && !(a == 192 && b == 168)
        && !(a == 198 && (18..=19).contains(&b))
        && !(a == 198 && b == 51 && c == 100)
        && !(a == 203 && b == 0 && c == 113)
}

/// Runs one https request and returns the server's answer.
async fn request_inner(
    request: Request<'_>,
    credentials: Option<Credentials<'_>>,
    public_only: bool,
) -> Result<Response> {
    let (host, port, path) = split_url(request.url)?;
    let authority = if port == PORT {
        String::from(host)
    } else {
        format!("{host}:{port}")
    };
    let message = wire::encode(HttpRequest {
        method: request.method,
        host: &authority,
        path,
        headers: request.headers,
        body: request.body,
    })?;
    let address = dns::resolve(host).await?;
    if public_only && !public_ipv4(address) {
        bail!(PermissionDenied, "HTTPS destination is outside public IPv4");
    }
    let socket =
        builtins::socket::connect_tcp(SocketAddr::from((address, port)))
            .await?;
    let fd = socket.as_raw_fd();
    let response = async {
        let mut session =
            handshake::connect(fd, host, credentials.as_ref()).await?;
        send_message(fd, &mut session.client, &message).await?;
        read_response(fd, &mut session).await
    }
    .await;
    let closed = socket.close().await;
    let response = response?;
    closed?;
    Ok(response)
}
