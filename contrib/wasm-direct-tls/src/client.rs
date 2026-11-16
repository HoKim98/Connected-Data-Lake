//! An https client on top of a TLS 1.2 or 1.3 session.

use alloc::{boxed::Box, format, string::String, vec::Vec};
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
pub use wasm_direct_http::wire::HttpResponse as Response;
use wasm_direct_http::wire::{HttpRequest, ResponseDecoder, encode};

use crate::{
    consts::client::{
        DOWNLOAD_METHODS, HALT_SLICE, LOCATION, PLAIN_PORT, PLAIN_READ, PORT,
        TEMPORARY_REDIRECT,
    },
    handshake::{self, Session},
    record,
};

use self::meter::Meter;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod linux;
mod lookup;
mod meter;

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

/// A stop signal a request watches: when it is set, the request answers at
/// once and leaves the peer.
pub trait Halt {
    /// True once the request must end.
    fn halted(&self) -> bool;
    /// Resolves once the request must end.
    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>>;
}

/// The halt of a request that runs to its answer.
pub(crate) struct Endless;

impl Halt for Endless {
    fn halted(&self) -> bool {
        false
    }

    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(core::future::pending())
    }
}

/// The answer of work that runs to its end: under [`Endless`] or with the
/// halt absent.
pub(crate) fn answered<T>(answer: Option<T>) -> Result<T> {
    answer.ok_or_else(|| error!(Interrupted, "the work ended at its halt"))
}

/// The first of a piece of work and a halt.
enum Raced<T, W> {
    /// The work ended with this value.
    Done(T),
    /// The halt comes first; the work returns unfinished.
    Halted(W),
}

/// Polls work and its halt while keeping submitted operation storage owned.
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

/// A native Linux halt interrupts an owned socket and retires the submitted
/// completion before releasing its buffer. The caller retains socket closure.
pub(crate) async fn settle<'a, T>(
    work: Pin<Box<dyn Future<Output = T> + 'a>>,
    halt: &dyn Halt,
    socket: RawFd,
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
            // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
            // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
            // Keep the native receive and its eDMA slot alive through CQ.
            cfg_select! {
                any(target_os = "linux", target_os = "macos") => {
                    linux::interrupt(socket);
                    let _ = work.await;
                }
                _ => {
                    let _ = socket;
                    // Other targets retain their existing host-owned lifetime.
                    core::mem::forget(work);
                }
            }
            None
        }
    }
}

/// Receives up to `count` bytes, or answers `Ok(None)` when `halt` ends the
/// read first; an empty chunk marks a closed connection. Each receive owns a
/// buffer inside its future through completion of the admitted native read.
async fn recv_some_halting(
    fd: RawFd,
    count: u64,
    halt: &dyn Halt,
) -> Result<Option<Vec<u8>>> {
    let receive = Box::pin(async move {
        let mut chunk = Vec::new();
        // 교시: "로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을
        // 원칙으로 한다."
        // Deliver the available HTTP bytes to its framing decoder. The
        // exact-record reader below accumulates chunks to its target length.
        let read = builtins::socket::recv(fd, &mut chunk, count, true).await;
        read.map(|_| chunk)
    });
    settle(receive, halt, fd).await.transpose()
}

/// Fills a buffer with exactly the requested number of bytes, or answers
/// `Ok(false)` when `halt` ends the read first. With `halt` absent each
/// receive lands in `dst` in place; under a halt each receive owns its
/// buffer.
pub(crate) async fn recv_exact(
    fd: RawFd,
    dst: &mut Vec<u8>,
    length: usize,
    halt: Option<&dyn Halt>,
) -> Result<bool> {
    while dst.len() < length {
        let count = u64::try_from(length - dst.len()).unwrap_or(u64::MAX);
        let closed = match halt {
            None => builtins::socket::recv(fd, dst, count, false).await? == 0,
            Some(halt) => {
                let Some(chunk) = recv_some_halting(fd, count, halt).await?
                else {
                    return Ok(false);
                };
                dst.extend_from_slice(&chunk);
                chunk.is_empty()
            }
        };
        if closed {
            bail!(UnexpectedEof, "the peer closed the connection");
        }
    }
    Ok(true)
}

/// Opens TCP while retaining an admitted connection attempt through its
/// native completion. A halted attempt releases its returned descriptor.
pub(crate) async fn connect_halting(
    address: SocketAddr,
    halt: &dyn Halt,
) -> Result<Option<OwnedFd>> {
    if halt.halted() {
        return Ok(None);
    }
    let connect = Box::pin(builtins::socket::connect_tcp(address));
    match (Race {
        work: Some(connect),
        halt: halt.halting(),
    })
    .await
    {
        Raced::Done(answer) => answer.map(Some),
        Raced::Halted(connect) => {
            // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를
            // 통해서만 가능하고, 예외는 없다."
            // The connect owner consumes both connect and close completions.
            cfg_select! {
                any(target_os = "linux", target_os = "macos") => {
                    if let Ok(socket) = connect.await {
                        socket.close().await?;
                    }
                }
                _ => core::mem::forget(connect),
            }
            Ok(None)
        }
    }
}

/// Answers the post handshake messages of one record: a TLS 1.2 peer's
/// `HelloRequest` takes a `no_renegotiation` warning, and a TLS 1.3
/// `KeyUpdate` moves the keys forward.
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
                if let Err(error) =
                    session.client.send(fd, record::ALERT, &[2, 10]).await
                {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to send an alert: {error}"
                    );
                }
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

/// Closes the socket of a finished exchange and answers its result: an
/// exchange a halt ends answers `Ok(None)` whatever the close answers, and
/// every other exchange carries the close's error after its own.
async fn close<T>(
    socket: OwnedFd,
    answer: Result<Option<T>>,
) -> Result<Option<T>> {
    let closed = socket.close().await;
    match answer {
        Ok(None) => Ok(None),
        answer => {
            let answer = answer?;
            closed?;
            Ok(answer)
        }
    }
}

/// Runs one `https` (or plaintext `http`) request anchored in the system
/// trust bundle and returns the server's answer.
pub async fn request(request: Request<'_>) -> Result<Response> {
    answered(exchange(request, None, &Endless, None).await?)
}

/// Runs one request anchored in the authorities of `credentials` and
/// presenting its client identity.
pub async fn request_with_credentials(
    request: Request<'_>,
    credentials: Credentials<'_>,
) -> Result<Response> {
    answered(exchange(request, Some(&credentials), &Endless, None).await?)
}

/// Runs one request as [`request_with_credentials`] does and stops reading
/// once the decoded body grows past `limit` bytes: that answer carries the
/// head with an empty body.
pub async fn request_bounded(
    request: Request<'_>,
    credentials: Credentials<'_>,
    limit: usize,
) -> Result<Response> {
    let limit = Some(limit);
    answered(exchange(request, Some(&credentials), &Endless, limit).await?)
}

/// Resolves a name to one IPv4 address.
pub async fn resolve(host: &str) -> Result<Ipv4Addr> {
    answered(lookup::resolve(host, &Endless).await?)
}

/// Resolves a name as [`resolve`] does, or answers `Ok(None)` when `halt`
/// ends the lookup first.
pub(crate) async fn resolve_halting(
    host: &str,
    halt: &dyn Halt,
) -> Result<Option<Ipv4Addr>> {
    lookup::resolve(host, halt).await
}

impl Request<'_> {
    /// Runs this request until the server answers or `halt` ends it
    /// (`Ok(None)`); see [`exchange`].
    pub async fn halting(self, halt: &impl Halt) -> Result<Option<Response>> {
        exchange(self, None, halt, None).await
    }

    /// Runs this request as [`Request::halting`] does, anchored in the
    /// authorities of `credentials` and presenting its client identity.
    pub async fn halting_with_credentials(
        self,
        credentials: &Credentials<'_>,
        halt: &impl Halt,
    ) -> Result<Option<Response>> {
        exchange(self, Some(credentials), halt, None).await
    }

    /// Runs an authenticated request with a body allowance and cancellation.
    pub async fn halting_bounded_with_credentials(
        self,
        credentials: &Credentials<'_>,
        halt: &impl Halt,
        limit: usize,
    ) -> Result<Option<Response>> {
        exchange(self, Some(credentials), halt, Some(limit)).await
    }
}

/// Decodes HTTP bytes after the TLS record layer authenticates them,
/// checking `halt` between record receives and selecting each stalled
/// receive against it; with a `limit` it answers the head once the decoded
/// body grows past it.
async fn read_response(
    fd: RawFd,
    session: &mut Session,
    halt: &dyn Halt,
    limit: Option<usize>,
) -> Result<Option<Response>> {
    // 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위
    // 주기로 버전을 확인해 무중단 롤아웃을 한다."
    // Meter owns the caller's byte limit before bytes reach the decoder.
    let mut decoder = match limit {
        Some(_) => ResponseDecoder::with_body_capacity(usize::MAX),
        None => ResponseDecoder::new(),
    };
    let mut meter = limit.map(Meter::new);
    let mut pending = Vec::new();
    loop {
        if halt.halted() {
            return Ok(None);
        }
        let (kind, plaintext) = match session.server.recv(fd, Some(halt)).await
        {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(None),
            Err(error) if *error.kind() == ErrorKind::UnexpectedEof => {
                return decoder.finish(true).map(Some);
            }
            Err(error) => {
                if session.server.is_tls12()
                    && *error.kind() == ErrorKind::PermissionDenied
                    && let Err(alert) =
                        session.client.send(fd, record::ALERT, &[2, 20]).await
                {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to send an alert: {alert}"
                    );
                }
                return Err(error);
            }
        };
        match kind {
            record::APPLICATION => {
                if let Some(head) =
                    meter.as_mut().and_then(|meter| meter.push(&plaintext))
                {
                    return Ok(Some(head));
                }
                if decoder.push(&plaintext)? {
                    return decoder.finish(false).map(Some);
                }
            }
            record::HANDSHAKE => {
                post_handshake(fd, session, &mut pending, &plaintext).await?;
            }
            record::ALERT => return decoder.finish(true).map(Some),
            _ => bail!(InvalidData, "the server sent an unusable record"),
        }
    }
}

/// Decodes a plaintext HTTP answer, selecting each stalled receive against
/// `halt`; with a `limit` it answers the head once the decoded body grows
/// past it.
async fn read_plain(
    fd: RawFd,
    halt: &dyn Halt,
    limit: Option<usize>,
) -> Result<Option<Response>> {
    // Meter also owns the caller's byte limit for a plaintext connection.
    let mut decoder = match limit {
        Some(_) => ResponseDecoder::with_body_capacity(usize::MAX),
        None => ResponseDecoder::new(),
    };
    let mut meter = limit.map(Meter::new);
    loop {
        let Some(chunk) = recv_some_halting(fd, PLAIN_READ, halt).await? else {
            return Ok(None);
        };
        if chunk.is_empty() {
            return decoder.finish(true).map(Some);
        }
        if let Some(head) = meter.as_mut().and_then(|meter| meter.push(&chunk))
        {
            return Ok(Some(head));
        }
        if decoder.push(&chunk)? {
            return decoder.finish(false).map(Some);
        }
    }
}

/// The port a target reaches when its URL omits one: 443 for https, 80 for
/// http.
const fn default_port(secure: bool) -> u16 {
    if secure { PORT } else { PLAIN_PORT }
}

/// Splits an `https` or `http` target into its scheme (`true` for https),
/// host, port and path.
pub(crate) fn split_target(url: &str) -> Result<(bool, &str, u16, &str)> {
    let (secure, rest) = match url.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (
            false,
            url.strip_prefix("http://").ok_or_else(|| {
                error!(InvalidInput, "the target requires an http or https URL")
            })?,
        ),
    };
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
        None => (authority, default_port(secure)),
    };
    if host.is_empty() {
        bail!(InvalidInput, "the target requires a host");
    }
    Ok((secure, host, port, path))
}

/// Runs one request that ends early at a halt, anchored in the authorities
/// of `credentials` when it carries them. Every phase gives way to the halt:
/// name resolution, the TCP connect, the TLS handshake, the request slices
/// and each response receive. Linux retains admitted completions before
/// closing the socket and answering `Ok(None)` at its halt. A
/// `limit` ends the read once the decoded body grows past it, and the
/// answer carries the head with an empty body.
async fn exchange(
    request: Request<'_>,
    credentials: Option<&Credentials<'_>>,
    halt: &dyn Halt,
    limit: Option<usize>,
) -> Result<Option<Response>> {
    // 교시: "HTTP 307 로 https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob
    // 를 실제로 다운로드하게 하고"
    // The package origin resolves its public name to one immutable blob.
    let response = exchange_once(
        Request {
            method: request.method,
            url: request.url,
            headers: request.headers,
            body: request.body,
        },
        credentials,
        halt,
        limit,
    )
    .await?;
    if let Some(response) = &response
        && response.status == TEMPORARY_REDIRECT
        && DOWNLOAD_METHODS.contains(&request.method)
        && let Some((_, location)) = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(LOCATION))
    {
        let (secure, host, port, _) = split_target(request.url)?;
        let (next_secure, next_host, next_port, _) = split_target(location)?;
        if secure == next_secure
            && host.eq_ignore_ascii_case(next_host)
            && port == next_port
        {
            return exchange_once(
                Request {
                    url: location,
                    ..request
                },
                credentials,
                halt,
                limit,
            )
            .await;
        }
    }
    Ok(response)
}

async fn exchange_once(
    request: Request<'_>,
    credentials: Option<&Credentials<'_>>,
    halt: &dyn Halt,
    limit: Option<usize>,
) -> Result<Option<Response>> {
    let (secure, host, port, path) = split_target(request.url)?;
    let authority = if port == default_port(secure) {
        String::from(host)
    } else {
        format!("{host}:{port}")
    };
    let wire = encode(HttpRequest {
        method: request.method,
        host: &authority,
        path,
        headers: request.headers,
        body: request.body,
    })?;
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
        let mut session = if secure {
            let connect = Box::pin(handshake::connect(fd, host, credentials));
            let Some(session) = settle(connect, halt, fd).await else {
                return Ok(None);
            };
            Some(session?)
        } else {
            None
        };
        for slice in wire.chunks(HALT_SLICE) {
            if halt.halted() {
                return Ok(None);
            }
            match session.as_mut() {
                Some(session) => {
                    session
                        .client
                        .send_message(fd, record::APPLICATION, slice)
                        .await?
                }
                None => builtins::socket::send_exact(slice, fd).await?,
            }
        }
        match session.as_mut() {
            Some(session) => read_response(fd, session, halt, limit).await,
            None => read_plain(fd, halt, limit).await,
        }
    }
    .await;
    close(socket, response).await
}

/// One https connection that carries consecutive requests to its origin: the
/// handshake runs once at [`Connection::open_halting`] and every later
/// request costs its own exchange alone.
pub struct Connection {
    socket: OwnedFd,
    session: Session,
    authority: String,
}

impl Connection {
    /// Resolves, connects and completes the handshake toward the origin of
    /// `url`, anchored in the authorities of `credentials`, or answers
    /// `Ok(None)` when `halt` ends it first.
    pub async fn open_halting(
        url: &str,
        credentials: &Credentials<'_>,
        halt: &impl Halt,
    ) -> Result<Option<Self>> {
        let (secure, host, port, _) = split_target(url)?;
        if !secure {
            bail!(InvalidInput, "a kept connection requires an https URL");
        }
        let authority = if port == default_port(secure) {
            String::from(host)
        } else {
            format!("{host}:{port}")
        };
        let Some(address) = lookup::resolve(host, halt).await? else {
            return Ok(None);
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
        let connect = Box::pin(handshake::connect(fd, host, Some(credentials)));
        match settle(connect, halt, fd).await {
            Some(Ok(session)) => Ok(Some(Self {
                socket,
                session,
                authority,
            })),
            Some(Err(error)) => close(socket, Err(error)).await,
            None => close(socket, Ok(None)).await,
        }
    }

    /// Sends one request to this connection's origin and reads its framed
    /// answer, or answers `Ok(None)` when `halt` ends it first; the answer
    /// carries the head alone once the decoded body grows past `limit`.
    pub async fn exchange_halting(
        &mut self,
        request: Request<'_>,
        halt: &impl Halt,
        limit: usize,
    ) -> Result<Option<Response>> {
        let (_, _, _, path) = split_target(request.url)?;
        let mut head = format!(
            "{} {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n",
            request.method,
            self.authority,
            request.body.len()
        );
        for (name, value) in request.headers {
            if name.is_empty()
                || name
                    .bytes()
                    .any(|byte| !byte.is_ascii_alphanumeric() && byte != b'-')
                || value
                    .bytes()
                    .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                bail!(InvalidInput, "invalid request header");
            }
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut wire = head.into_bytes();
        wire.extend_from_slice(request.body);
        let fd = self.socket.as_raw_fd();
        for slice in wire.chunks(HALT_SLICE) {
            if halt.halted() {
                return Ok(None);
            }
            self.session
                .client
                .send_message(fd, record::APPLICATION, slice)
                .await?;
        }
        read_response(fd, &mut self.session, halt, Some(limit)).await
    }

    /// Closes this connection's socket.
    pub async fn close(self) -> Result<()> {
        self.socket.close().await
    }
}
