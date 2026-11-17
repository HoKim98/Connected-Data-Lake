#[cfg(all(feature = "runtime", feature = "std"))]
use alloc::sync::Arc;
use alloc::{
    boxed::Box, collections::BTreeMap, format, rc::Rc, string::String, vec::Vec,
};
use core::{
    cell::UnsafeCell,
    fmt,
    marker::PhantomData,
    mem,
    net::SocketAddr,
    ops,
    pin::{Pin, pin},
    ptr,
    task::{Context, Poll},
};

use base64::{Engine, engine::general_purpose};
use bytes::{Bytes, BytesMut};
use futures_async_stream::stream;
use regex::Regex;
use ring::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use wasm_direct_core::{
    buf::Buf,
    builtins,
    edma::stream::WorkStream,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd},
    fs::File,
    futures::{Stream, StreamExt, TryStreamExt},
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};

use crate::{
    HeaderMap, HttpHeaderMap, HttpMethod, HttpState, HttpStatusCode,
    HttpVersion, Url,
    consts::{
        WEBSOCKET_LENGTH_IS_SIXTEEN_BIT, WEBSOCKET_LENGTH_IS_SIXTY_FOUR_BIT,
        WEBSOCKET_MASK_SIZE,
    },
};

#[inline]
fn mask_256(data: &mut [u8], mask: &[u8; WEBSOCKET_MASK_SIZE]) {
    mask_256_fallback(data, mask)
}

#[inline]
fn mask_256_fallback(data: &mut [u8], mask: &[u8; WEBSOCKET_MASK_SIZE]) {
    for i in 0..data.len() {
        data[i] ^= mask[i % 4];
    }
}

#[derive(Default)]
struct HexBuffer {
    buf: [u8; 8],
    offset: usize,
}

impl HexBuffer {
    const fn format_from(&mut self, mut value: usize) -> &[u8] {
        const HEX: &[u8] = b"0123456789abcdef";

        // do nothing if the value is zero
        if value == 0 {
            return &[];
        }

        // traverse
        self.offset = self.buf.len();
        while value > 0 {
            self.offset -= 1;
            self.buf[self.offset] = HEX[value & 0xf];
            value >>= 4;
        }
        &self.buf[self.offset..]
    }
}

/// A simple HTTP handle.
#[repr(transparent)]
pub struct HttpHandle<T: 'static = usize>(pub(super) &'static mut HttpState<T>);

const impl<T: 'static> AsRawFd for HttpHandle<T> {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.0.fd
    }
}

impl<T: 'static> HttpHandle<T> {
    /// Enables the chunking mode.
    #[inline]
    pub const fn chunked(&mut self) {
        self.0.chunk_mode.chunked = true
    }

    #[inline]
    const unsafe fn clone(&mut self) -> Self {
        unsafe {
            let ptr = ptr::from_mut(self.0);
            Self(ptr.as_mut_unchecked())
        }
    }

    /// Returns the HTTP headers.
    #[inline]
    pub const fn headers(&self) -> HttpHeaderMap<'_, T> {
        HttpHeaderMap { state: self.0 }
    }

    /// Returns an HTTP host.
    #[inline]
    pub const fn host(&self) -> &str
    where
        T: [const] Primitive,
    {
        self.0.host()
    }

    /// Returns a [`HttpMethod`].
    #[inline]
    pub const fn method(&self) -> &HttpMethod {
        &self.0.method
    }

    /// Returns a path, including the query string.
    #[inline]
    const fn path_raw(&self) -> &str
    where
        T: [const] Primitive,
    {
        self.0.path()
    }

    /// Returns an HTTP scheme.
    #[inline]
    pub const fn scheme(&self) -> &str {
        self.0.scheme.as_str()
    }

    /// Sends a `404 Not Found` response directly.
    async fn send_not_found(&self) -> Result<()> {
        self.0.assert_not_broken()?;

        let src = b"HTTP/1.1 404\r\nContent-Length: 0\r\n\r\n";
        let dst = self.0.fd;
        let count = src.len().to_u64();
        let nonblock = false;
        builtins::socket::send(src, dst, count, nonblock).await?;
        Ok(())
    }

    /// Returns a [`HttpVersion`].
    #[inline]
    pub const fn version(&self) -> &HttpVersion {
        &self.0.version
    }
}

impl<T: 'static> HttpHandle<T>
where
    T: Primitive,
{
    #[inline]
    fn assert_get_header_first(&self, name: &str) -> Result<&str> {
        match self.get_header_first(name) {
            Some(header) => Ok(header),
            None => bail!(InvalidData, "header {name:?} not found"),
        }
    }

    #[inline]
    fn assert_match_header_first(&self, name: &str, value: &str) -> Result<()> {
        match self.get_header_first(name) {
            Some(header) if header.eq_ignore_ascii_case(value) => Ok(()),
            Some(header) => bail!(
                InvalidData,
                "mismatched header: expected {value:?} but given {header:?}"
            ),
            None => bail!(InvalidData, "header {name:?} not found"),
        }
    }

    /// Downloads a body into a buffer. If part of the buffer is consumed, the
    /// remainder is returned.
    #[inline]
    pub async fn body(&mut self) -> Result<Vec<u8>> {
        self.0.body().await
    }

    /// Downloads thread-safe chunks as a stream. If part of the buffer is
    /// consumed, the remainder is returned.
    ///
    /// The command does not handle the connection lifetime. All content is
    /// assumed to be downloaded.
    #[inline]
    pub fn byte_chunks(
        &mut self,
    ) -> impl Stream<Item = Result<Bytes>> + use<T> {
        self.0.byte_chunks()
    }

    /// Downloads chunks as a stream. If part of the buffer is consumed, the
    /// remainder is returned.
    #[inline]
    pub fn chunks(&mut self) -> impl Stream<Item = Result<&[u8]>> {
        self.0.chunks()
    }

    /// Returns a first matched header value.
    #[inline]
    pub fn get_header_first(&self, name: &str) -> Option<&str> {
        self.headers().get_str(name)
    }

    /// Handles an error if possible.
    #[inline]
    pub async fn handle_error(self, error: Error) -> HttpResponse {
        // Do nothing if the pipe was already broken.
        if self.0.fd.is_broken() {
            return HttpResponse { _private: () };
        }

        // Do nothing if the request payload was already consumed.
        if !self.0.is_handle() {
            return HttpResponse { _private: () };
        }

        // Commit
        if let Ok(builder) = self.response(Self::status_of(&error)).await
            && let Err(error) = builder.send().await
        {
            ::wasm_direct_core::tracing::warn!(
                "failed to send an error response: {error}"
            );
        }

        // Complete
        HttpResponse { _private: () }
    }

    /// Answers the status code of the response [`Self::handle_error`]
    /// sends for `error`.
    #[inline]
    pub fn status_of(error: &Error) -> u16 {
        // Infer a status code
        let status_code = match error.kind() {
            ErrorKind::AlreadyExists
            | ErrorKind::ArgumentListTooLong
            | ErrorKind::DirectoryNotEmpty
            | ErrorKind::InvalidData
            | ErrorKind::InvalidFilename
            | ErrorKind::InvalidInput
            | ErrorKind::IsADirectory
            | ErrorKind::NotADirectory
            | ErrorKind::ReadOnlyFilesystem
            | ErrorKind::WriteZero => HttpStatusCode::BadRequest,
            ErrorKind::ConnectionRefused | ErrorKind::PermissionDenied => {
                HttpStatusCode::Forbidden
            }
            ErrorKind::NotFound => HttpStatusCode::NotFound,
            ErrorKind::ExecutableFileBusy | ErrorKind::ResourceBusy => {
                HttpStatusCode::Conflict
            }
            ErrorKind::FileTooLarge => HttpStatusCode::ContentTooLarge,
            ErrorKind::QuotaExceeded => HttpStatusCode::TooManyRequests,
            ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::CrossesDevices
            | ErrorKind::Interrupted
            | ErrorKind::NotSeekable
            | ErrorKind::Other
            | ErrorKind::OutOfMemory
            | ErrorKind::StaleNetworkFileHandle
            | ErrorKind::UnexpectedEof
            | ErrorKind::WouldBlock => HttpStatusCode::InternalServerError,
            ErrorKind::Unsupported =>  HttpStatusCode::NotImplemented,
            ErrorKind::AddrInUse
            | ErrorKind::AddrNotAvailable
            | ErrorKind::ConnectionAborted
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::NotConnected => HttpStatusCode::BadGateway,
            ErrorKind::TimedOut => HttpStatusCode::GatewayTimeout,
            ErrorKind::StorageFull | ErrorKind::TooManyLinks => {
                HttpStatusCode::InsufficientStorage
            }
            ErrorKind::Deadlock /* | ErrorKind::FilesystemLoop */ => {
                HttpStatusCode::LoopDetected
            }
        };

        status_code.into()
    }

    /// Returns a path.
    #[inline]
    pub fn path(&self) -> &str {
        let path = self.path_raw();
        match path.split_once('?') {
            Some((path, _)) => path,
            None => path,
        }
    }

    /// Decodes an HTTP query.
    #[cfg(feature = "serde-urlencoded")]
    #[inline]
    pub fn query<V>(&self) -> Result<V>
    where
        V: ::serde::de::DeserializeOwned,
    {
        let input = self.query_str().unwrap_or_default();
        let msg = crate::codec::form::from_str(input)
            .map_err(crate::codec::Error::into_query_core)?;
        Ok(msg)
    }

    /// Returns an HTTP query string if exists. The string is still encoded with
    /// `x-www-form-urlencoded` format.
    #[inline]
    pub fn query_str(&self) -> Option<&str> {
        let (_, query) = self.path_raw().split_once('?')?;
        Some(query)
    }

    /// Returns a [`HttpRoutePattern`].
    #[inline]
    pub fn route(&self) -> HttpRoutePattern<'_> {
        HttpRoutePattern {
            path: self.path(),
            method: Some(*self.method()),
        }
    }

    /// Returns an HTTP [`Url`].
    #[inline]
    pub fn url(&self) -> Url<'_> {
        Url::from_parts(self.scheme(), self.host(), self.path_raw())
    }

    /// Returns an HTTP URL as a string.
    #[inline]
    pub fn url_string(&self) -> String {
        let scheme = self.scheme();
        let host = self.host();
        let path = self.path_raw();
        format!("{scheme}://{host}{path}")
    }

    /// Upgrades it to [HttpWebSocketHandle] (RFC 6455) if possible.
    #[inline]
    pub async fn upgrade_ws(self) -> Result<WebSocketHandle<T>> {
        // validate headers
        // 교시: "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint 를 가진다."
        // HTTP connection options are comma-separated, case-insensitive
        // tokens, including those normalized by the public Ingress.
        let connection = self.assert_get_header_first("connection")?;
        if !connection
            .split(',')
            .any(|value| value.trim().eq_ignore_ascii_case("Upgrade"))
        {
            bail!(InvalidData, "the connection header requires Upgrade");
        }
        self.assert_match_header_first("upgrade", "websocket")?;
        self.assert_match_header_first("sec-websocket-version", "13")?;
        if self.0.payload_remaining() != 0 {
            bail!(InvalidData, "dirty websocket buffer");
        }

        // get user-side key
        let key = self.assert_get_header_first("sec-websocket-key")?;

        // calculate an accept hash
        let mut context = digest::Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        context.update(key.as_bytes());
        context.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"); // magic
        let accept_hash = context.finish();

        // fill in the buffer
        let mut buf = [0u8; 109];
        buf[..77].copy_from_slice(b"HTTP/1.1 101\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
        general_purpose::STANDARD
            .encode_slice(accept_hash.as_ref(), &mut buf[77..105])
            .expect("invalid base64 buffer");
        buf[105..].copy_from_slice(b"\r\n\r\n");

        // accept upgrade
        let src = &buf;
        let dst = self.0.fd;
        let count = src.len().to_u64();
        let nonblock = false;
        builtins::socket::send(src, dst, count, nonblock).await?;

        // ready
        Ok(WebSocketHandle(self.0))
    }

    /// Downloads an XML body into a buffer. If part of the buffer is consumed,
    /// the remainder is used.
    #[cfg(feature = "serde-xml")]
    #[inline]
    pub async fn xml<V>(&mut self) -> Result<V>
    where
        V: ::serde::de::DeserializeOwned,
    {
        let body = self.0.body().await?;
        let data = crate::codec::xml::from_slice(body.as_slice())
            .map_err(crate::codec::Error::into_core)?;
        Ok(data)
    }
}

impl<T: 'static> HttpHandle<T>
where
    T: Primitive,
{
    // Ordered by the status code

    /// Starts building an HTTP response with `200` status code.
    #[inline]
    pub async fn ok(self) -> Result<HttpResponseBuilder<T>> {
        self.response(200).await
    }

    /// Starts building an HTTP response with `204` status code.
    #[inline]
    pub async fn empty(self) -> Result<HttpResponseBuilder<T>> {
        self.response(204).await
    }

    /// Starts building an HTTP response with `404` status code.
    #[inline]
    pub async fn not_found(self) -> Result<HttpResponseBuilder<T>> {
        self.response(404).await
    }

    /// Starts building an HTTP response with `500` status code.
    #[inline]
    pub async fn internal_server_error(self) -> Result<HttpResponseBuilder<T>> {
        self.response(500).await
    }
}

impl<T: 'static> HttpHandle<T>
where
    T: Primitive,
{
    pub async fn response(
        self,
        status_code: u16,
    ) -> Result<HttpResponseBuilder<T>> {
        // consume the remaining buffers
        self.0.drop_body().await?;

        // get parameters
        let version = *self.version();

        // format the numeric values
        let buf = &mut self.0.buf_u16;
        let status_code = status_code.format_into(buf).as_bytes();

        // clear the headers
        self.0.spec.headers_length = T::ZERO;
        self.0.spec.content_length = 0;

        // clear the buffer
        self.0.buf.clear();
        self.0.spec.payload_offset = T::ZERO;

        // HTTP: version
        self.0.buf.extend_from_slice(version.as_str().as_bytes());
        self.0.buf.push(b' ');

        // HTTP: status code
        self.0.buf.extend_from_slice(status_code);
        self.0.buf.extend_from_slice(b"\r\n");

        Ok(HttpResponseBuilder(self.0))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum WebSocketOpcodeType {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
    Unknown(u8),
}

#[derive(Copy, Clone)]
#[repr(transparent)]
struct WebSocketOpcode(u8);

impl fmt::Debug for WebSocketOpcode {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketOpcode")
            .field("fin", &self.is_fin())
            .field("opcode", &self.ty())
            .finish()
    }
}

impl WebSocketOpcode {
    #[inline]
    const fn code(&self) -> u8 {
        self.0 & 0x0F
    }

    #[inline]
    const fn is_fin(&self) -> bool {
        self.code() & 0b1000_0000 == 0b1000_0000
    }

    #[inline]
    const fn ty(&self) -> WebSocketOpcodeType {
        match self.code() {
            0x00 => WebSocketOpcodeType::Continuation,
            0x01 => WebSocketOpcodeType::Text,
            0x02 => WebSocketOpcodeType::Binary,
            0x08 => WebSocketOpcodeType::Close,
            0x09 => WebSocketOpcodeType::Ping,
            0x0A => WebSocketOpcodeType::Pong,
            code => WebSocketOpcodeType::Unknown(code),
        }
    }
}

#[derive(Copy, Clone)]
#[repr(transparent)]
struct WebSocketPayload(u8);

impl fmt::Debug for WebSocketPayload {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketPayload")
            .field("bits", &self.0)
            .field("masked", &self.is_masked())
            .field("payload_length_unmasked", &self.payload_length_unmasked())
            .finish()
    }
}

impl WebSocketPayload {
    #[inline]
    const fn is_masked(&self) -> bool {
        self.0 & 0b1000_0000 == 0b1000_0000
    }

    #[inline]
    const fn payload_length_type(&self) -> WebSocketPayloadLengthType {
        let len = self.payload_length_unmasked();
        match len {
            0x00..0x7E => WebSocketPayloadLengthType::Bit7(len),
            0x7E => WebSocketPayloadLengthType::Bit16,
            0x7F => WebSocketPayloadLengthType::Bit64,
            _ => unreachable!(),
        }
    }

    #[inline]
    const fn payload_length_unmasked(&self) -> u8 {
        self.0 & 0b0111_1111
    }
}

#[derive(Copy, Clone, Debug)]
enum WebSocketPayloadLengthType {
    /// 7 bits in length
    Bit7(u8),
    /// 16 bits in length
    Bit16,
    /// 64 bits in length
    Bit64,
}

/// A WebSocket frame header.
#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct WebSocketFrameHeader {
    opcode: WebSocketOpcode,
    payload: WebSocketPayload,
}

/// An owned WebSocket frame.
#[derive(Clone)]
pub struct WebSocketFrame {
    header: WebSocketFrameHeader,
    mask: [u8; WEBSOCKET_MASK_SIZE],
    buf: Bytes,
}

impl fmt::Debug for WebSocketFrame {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketFrame")
            .field("opcode", &self.header.opcode.ty())
            .field("bytes", &self.as_slice())
            .finish()
    }
}

impl Buf for WebSocketFrame {
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        // SAFETY: The offset must be valid.
        unsafe { self.buf.as_ptr().byte_add(Self::OFFSET) }
    }

    #[inline]
    fn len(&self) -> usize {
        self.buf.len() - Self::OFFSET
    }
}

impl WebSocketFrame {
    /// An reserved space.
    const OFFSET: usize = size_of::<WebSocketFrameHeader>()
        + WEBSOCKET_MASK_SIZE
        + size_of::<u64>();

    /// Returns a final unmasked frame of the given opcode and payload.
    #[inline]
    pub fn new(opcode: u8, payload: &[u8]) -> Self {
        let mut buf = BytesMut::with_capacity(Self::OFFSET + payload.len());
        buf.resize(Self::OFFSET, 0);
        buf.extend_from_slice(payload);
        Self {
            header: WebSocketFrameHeader {
                opcode: WebSocketOpcode(0x80 | opcode), // FIN(1)
                payload: WebSocketPayload(0),
            },
            mask: [0; WEBSOCKET_MASK_SIZE],
            buf: buf.freeze(),
        }
    }

    /// Returns the inner bytes.
    #[inline]
    pub fn bytes(&self) -> Bytes {
        self.buf.slice(Self::OFFSET..)
    }

    /// Returns the reversed frame.
    #[inline]
    const fn flip(mut self) -> Self {
        self.header.payload.0 ^= 0x80; // MASK
        self
    }

    /// Returns `true` if the opcode is `binary`.
    #[inline]
    pub const fn is_binary(&self) -> bool {
        matches!(self.header.opcode.ty(), WebSocketOpcodeType::Binary)
    }

    /// Returns `true` if the opcode is `text`.
    #[inline]
    pub const fn is_text(&self) -> bool {
        matches!(self.header.opcode.ty(), WebSocketOpcodeType::Text)
    }

    /// Send the given frame.
    pub async fn send(self, dst: RawFd) -> Result<()> {
        let is_masked = self.header.payload.is_masked();
        let len = self.len();
        let mask_size = if is_masked { WEBSOCKET_MASK_SIZE } else { 0 };
        let offset = if is_masked { 0 } else { WEBSOCKET_MASK_SIZE };

        let Self { header, mask, buf } = self;

        // construct a frame using the same buffer (if possible)
        let mut buf: BytesMut = buf.into();
        let offset = match len.to_u64() {
            0..0x7E => {
                let offset = offset + size_of::<u64>();
                // SAFETY: this arm holds only while `len` is below
                // `0x7E`, which is what makes it a seven-bit length that
                // fits the header byte exactly.
                buf[offset + 1] = unsafe { u8::from_usize_unchecked(len) };
                offset
            }
            0x7E..0x10000 => {
                let offset = offset + size_of::<u64>() - size_of::<u16>();
                let offset_len =
                    offset + size_of::<WebSocketFrameHeader>() + mask_size;
                buf[offset + 1] = WEBSOCKET_LENGTH_IS_SIXTEEN_BIT;

                // SAFETY: this arm holds only while `len` is below
                // `0x10000`, which is what makes it a sixteen-bit length that
                // fits the extended field exactly.
                let len = unsafe { u16::from_usize_unchecked(len) };
                buf[offset_len..][..size_of::<u16>()]
                    .copy_from_slice(&len.to_be_bytes());
                offset
            }
            0x10000.. => {
                let offset_len =
                    offset + size_of::<WebSocketFrameHeader>() + mask_size;
                buf[offset + 1] = WEBSOCKET_LENGTH_IS_SIXTY_FOUR_BIT;
                buf[offset_len..][..size_of::<u64>()]
                    .copy_from_slice(&len.to_u64().to_be_bytes());
                offset
            }
        };
        buf[offset] = header.opcode.0;

        // validate the offset
        debug_assert!(
            offset.saturating_add(size_of::<WebSocketFrameHeader>())
                <= Self::OFFSET
        );

        // mask
        if is_masked {
            buf[offset + 1] |= 0x80;
            buf[(offset + size_of::<WebSocketFrameHeader>())..]
                [..WEBSOCKET_MASK_SIZE]
                .copy_from_slice(&mask);

            let data = &mut buf
                [(offset + size_of::<WebSocketFrameHeader>() + mask_size)..];
            mask_256(data, &mask)
        }

        // send a frame
        let src = &buf[offset..];
        builtins::socket::send_exact(src, dst).await
    }
}

/// A simple HTTP WebSocket (RFC 6455) handle.
pub struct WebSocketHandle<T: 'static = usize>(&'static mut HttpState<T>);

impl<T> WebSocketHandle<T> {
    /// Closes the socket.
    pub async fn close(self) -> Result<HttpResponse> {
        // do nothing if the socket is already closed or broken
        let fd = self.0.fd;
        if fd.is_broken() {
            return Ok(HttpResponse { _private: () });
        }

        // drop all received messages
        self.0.regard_broken();

        // send message
        let src: &[u8] = &[0x88, 0x00];
        let dst = fd;
        let count = src.len().to_u64();
        let nonblock = false;
        builtins::socket::send(src, dst, count, nonblock).await?;

        // complete
        Ok(HttpResponse { _private: () })
    }

    #[stream(item = WebSocketFrame)]
    async fn frames<'a>(&'a mut self) {
        let fd = self.0.fd;
        loop {
            // receive a frame header
            let header: WebSocketFrameHeader =
                match builtins::socket::recv_typed(fd).await {
                    Ok(header) => header,
                    Err(error) => {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to receive a websocket frame: {error}"
                        );

                        // break
                        self.0.regard_broken();
                        break;
                    }
                };

            // get mask bits
            let mut mask = [0; WEBSOCKET_MASK_SIZE];
            if header.payload.is_masked() {
                let src = fd;
                let dst = &mut mask;
                if let Err(error) =
                    builtins::socket::recv_buf_exact(src, dst).await
                {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to receive websocket mask bits: {error}"
                    );

                    // break
                    self.0.regard_broken();
                    break;
                }
            }

            // read payload length
            let len = match header.payload.payload_length_type() {
                WebSocketPayloadLengthType::Bit7(len) => len.into(),
                WebSocketPayloadLengthType::Bit16 => {
                    let src = fd;
                    let mut dst = [0; size_of::<u16>()];
                    if let Err(error) =
                        builtins::socket::recv_buf_exact(src, &mut dst).await
                    {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to receive websocket payload length(16): {error}"
                        );

                        // break
                        self.0.regard_broken();
                        break;
                    }
                    u16::from_be_bytes(dst).to_usize()
                }
                WebSocketPayloadLengthType::Bit64 => {
                    let src = fd;
                    let mut dst = [0; size_of::<u64>()];
                    if let Err(error) =
                        builtins::socket::recv_buf_exact(src, &mut dst).await
                    {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to receive websocket payload length(64): {error}"
                        );

                        // break
                        self.0.regard_broken();
                        break;
                    }

                    let len = u64::from_be_bytes(dst);
                    match len.try_to_usize() {
                        Some(len) => len,
                        None => {
                            #[cfg(feature = "tracing")]
                            ::wasm_direct_core::tracing::warn!(
                                "too large websocket payload length(64): {len}"
                            );

                            // break
                            self.0.regard_broken();
                            break;
                        }
                    }
                }
            };

            // prepare a payload buffer
            let offset = WebSocketFrame::OFFSET;
            let mut buf = BytesMut::with_capacity(len.saturating_add(offset));

            // regard as filled
            // SAFETY: This payload buffer must be filled.
            unsafe { buf.set_len(buf.capacity()) };

            // read payload
            if len > 0 {
                let src = fd;
                let dst = &mut buf[offset..];
                if let Err(error) =
                    builtins::socket::recv_buf_exact(src, dst).await
                {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to receive a websocket payload: {error}"
                    );

                    // break
                    self.0.regard_broken();
                    break;
                }
            }

            // unmask
            if header.payload.is_masked() {
                let data = &mut buf[offset..];
                mask_256(data, &mask)
            }

            // construct a frame
            let frame = WebSocketFrame {
                header,
                mask,
                buf: buf.into(),
            };

            // flip the direction
            let mut frame = frame.flip();

            // handle opcode
            match header.opcode.ty() {
                WebSocketOpcodeType::Text | WebSocketOpcodeType::Binary => {
                    // yield
                    yield frame;
                }
                WebSocketOpcodeType::Close => break,
                WebSocketOpcodeType::Ping => {
                    // construct a `pong` frame
                    frame.header.opcode.0 = 0x8A; // FIN(1), OpCode(0x8A = Pong)

                    // send a frame
                    if let Err(error) = frame.send(fd).await {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to pong websocket: {error}"
                        );

                        // break
                        self.0.regard_broken();
                        break;
                    }
                }
                WebSocketOpcodeType::Pong => continue,
                WebSocketOpcodeType::Continuation => {
                    #[cfg(feature = "tracing")]
                    ::wasm_direct_core::tracing::warn!(
                        "invalid websocket opcode: 0x00"
                    );

                    // break
                    self.0.regard_broken();
                    break;
                }
                WebSocketOpcodeType::Unknown(code) => {
                    ::wasm_direct_core::tracing::warn!(
                        "invalid websocket opcode: {code:X}"
                    );

                    // break
                    self.0.regard_broken();
                    break;
                }
            }
        }
    }

    /// Splits the websocket into receiver and sender.
    #[inline]
    pub fn split<'a>(
        &'a mut self,
    ) -> (impl Stream<Item = WebSocketFrame> + 'a, WebSocketSender<'a>) {
        let sender = WebSocketSender {
            _lifetime: PhantomData,
            fd: self.0.fd,
        };
        let frames = self.frames();
        (frames, sender)
    }
}

/// A simple HTTP WebSocket (RFC 6455) sender.
pub struct WebSocketSender<'a> {
    _lifetime: PhantomData<&'a ()>,
    fd: RawFd,
}

impl fmt::Debug for WebSocketSender<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketSender").finish()
    }
}

impl WebSocketSender<'_> {
    /// Sends an owned frame.
    #[inline]
    pub async fn send(&self, frame: WebSocketFrame) -> Result<()> {
        match frame.send(self.fd).await {
            Ok(()) => Ok(()),
            Err(error) => {
                #[cfg(feature = "tracing")]
                ::wasm_direct_core::tracing::warn!(
                    "failed to send a websocket frame: {error}"
                );
                Err(error)
            }
        }
    }
}

/// A simple HTTP response builder.
#[repr(transparent)]
pub struct HttpResponseBuilder<T: 'static = usize>(&'static mut HttpState<T>);

impl<T: 'static> HttpResponseBuilder<T>
where
    T: Primitive,
{
    /// Appends a custom header to the buffer.
    #[inline]
    pub fn append_header(&mut self, key: &str, value: &str) {
        self.0.buf.extend_from_slice(key.trim_ascii().as_bytes());
        self.0.buf.extend_from_slice(b": ");
        self.0.buf.extend_from_slice(value.trim_ascii().as_bytes());
        self.0.buf.extend_from_slice(b"\r\n");
    }

    /// Appends the headers to the buffer.
    #[inline]
    fn append_headers(&mut self, use_content_length: bool) {
        // format the numeric values
        let content_length = self.0.content_length;
        let buf = &mut self.0.buf_u64;
        let length = content_length.format_into(buf).as_bytes();

        // header: content-length
        if use_content_length {
            self.0.buf.extend_from_slice(b"Content-Length");
            self.0.buf.extend_from_slice(b": ");
            self.0.buf.extend_from_slice(length);
            self.0.buf.extend_from_slice(b"\r\n");
        }

        // complete header section
        self.0.buf.extend_from_slice(b"\r\n");
    }

    /// Sends an HTTP response with body.
    pub async fn body<B>(mut self, body: B) -> Result<HttpResponse>
    where
        B: Buf<Item = u8>,
    {
        // header: content-length
        let use_content_length = true;
        self.set_content_length(body.len().to_u64());
        self.append_headers(use_content_length);

        // copy to the buffer if the body is small
        if self.0.buf.available() >= body.len() {
            // append body
            let buf = &mut self.0.buf;
            buf.extend_from_slice(body.as_slice());

            // send all at once
            self.flush().await?;

            // complete
            return Ok(self.into_response());
        }

        // send buf
        self.flush().await?;

        // send body
        self.0.send_buf(body).await?;

        // complete
        Ok(self.into_response())
    }

    /// Sends an HTTP response with a file.
    pub async fn copy_from_file(mut self, file: File) -> Result<HttpResponse> {
        // header: content-length
        let use_content_length = true;
        self.append_headers(use_content_length);

        // send buf
        self.flush().await?;

        // send body
        let dst = self.0.fd;
        let dst_offset = -1;
        file.copy_to_pipe(dst, dst_offset).await?;

        // close
        if let Err(error) = file.close().await {
            ::wasm_direct_core::tracing::warn!(
                "failed to close a file: {error}"
            );
        }

        // complete
        Ok(self.into_response())
    }

    /// Flushes the buffer.
    #[inline]
    async fn flush(&mut self) -> Result<()> {
        self.0.send_buf(self.0.buf.as_slice()).await
    }

    #[inline]
    const fn into_response(self) -> HttpResponse {
        HttpResponse { _private: () }
    }

    /// Sends an HTTP response without body.
    #[inline]
    pub async fn send(mut self) -> Result<HttpResponse> {
        // header: content-length
        let use_content_length = true;
        self.append_headers(use_content_length);

        // send buf
        self.flush().await?;

        // complete
        Ok(self.into_response())
    }

    /// Sends an HTTP response as a stream.
    pub async fn send_stream<S, Item>(
        mut self,
        stream: S,
    ) -> Result<HttpResponse>
    where
        S: Stream<Item = Result<Item>>,
        Item: Buf<Item = u8>,
    {
        // header: transfer-encoding
        self.0
            .buf
            .extend_from_slice(b"Transfer-Encoding: chunked\r\n");

        // header: content-length
        let use_content_length = false;
        self.append_headers(use_content_length);

        // send buf
        self.flush().await?;

        // send chunks
        let mut stream = pin!(stream);
        let result = loop {
            // next chunk
            match stream.next().await {
                Some(Ok(chunk)) => {
                    // do nothing if the chunk is empty
                    if chunk.is_empty() {
                        continue;
                    }

                    // format the numeric values
                    let mut buf = HexBuffer::default();
                    let length = buf.format_from(chunk.len());

                    // send chunk size
                    self.0.send_buf(length).await?;
                    self.0.send_buf(b"\r\n").await?;

                    // send chunk
                    self.0.send_buf(chunk).await?;

                    // send trailing
                    self.0.send_buf(b"\r\n").await?;
                }
                Some(Err(error)) => break Err(error),
                None => break Ok(()),
            }
        };

        // send a last chunk
        self.0.send_buf(b"0\r\n\r\n").await?;

        // complete
        result?;
        Ok(self.into_response())
    }

    /// Sets a `Content-Length` header.
    #[inline]
    pub const fn set_content_length(&mut self, content_length: u64) {
        self.0.content_length = content_length
    }

    /// Sends an HTTP response with XML body.
    #[cfg(feature = "serde-xml")]
    #[inline]
    pub async fn xml<B>(self, body: &B) -> Result<HttpResponse>
    where
        B: ::serde::Serialize + ?Sized,
    {
        let s = crate::codec::xml::to_string(body)
            .map_err(crate::codec::Error::into_core)?;
        self.body(s.into_bytes()).await
    }
}

/// A simple HTTP response.
#[repr(transparent)]
pub struct HttpResponse {
    _private: (),
}

impl fmt::Debug for HttpResponse {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse").finish()
    }
}

type HttpHandlerFactory = Box<dyn FnMut() -> Option<Box<dyn HttpHandler>>>;

#[cfg(all(feature = "runtime", feature = "std"))]
type HttpHandlerFactorySend =
    Arc<dyn Fn() -> Option<Box<dyn HttpHandler>> + Send + Sync>;

struct HttpHandlerPoolInner {
    factory: HttpHandlerFactory,
    handlers: Vec<Box<dyn HttpHandler>>,
}

impl fmt::Debug for HttpHandlerPoolInner {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpHandlerPool").finish()
    }
}

/// A thread-local HTTP handler pool.
#[derive(Clone)]
pub struct HttpHandlerPool(Rc<UnsafeCell<HttpHandlerPoolInner>>);

impl fmt::Debug for HttpHandlerPool {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl HttpHandlerPool {
    /// Creates a new [`HttpHandlerPool`] with given `factory`.
    #[inline]
    pub fn new(factory: HttpHandlerFactory) -> Self {
        Self(Rc::new(UnsafeCell::new(HttpHandlerPoolInner {
            factory,
            handlers: Default::default(),
        })))
    }

    /// Returns a [`HttpHandlerInstance`].
    #[inline]
    pub fn pop(&self) -> Option<HttpHandlerInstance> {
        let handler = self.with(|pool| match pool.handlers.pop() {
            Some(handler) => Some(handler),
            None => (pool.factory)(),
        })?;

        Some(HttpHandlerInstance {
            handler: Box::leak(handler),
            pool: self.clone(),
        })
    }

    #[inline]
    pub fn push(&self, handler: Box<dyn HttpHandler>) {
        self.with(|pool| pool.handlers.push(handler))
    }

    #[inline]
    fn with<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut HttpHandlerPoolInner) -> R,
        R: 'static,
    {
        // SAFETY: The pool is not thread-safe, thus not shared across threads.
        let pool = unsafe { self.0.as_mut_unchecked() };
        f(pool)
    }
}

/// A generic HTTP handler.
pub trait HttpHandler: Future<Output = Result<HttpResponse>> {
    /// Registers an HTTP handle.
    fn register(&mut self, handle: HttpHandle);
}

struct DynamicHttpHandle<F, Fut> {
    future: mem::MaybeUninit<Fut>,
    resetter: F,
}

impl<F, Fut> Unpin for DynamicHttpHandle<F, Fut> {}

impl<F, Fut> Future for DynamicHttpHandle<F, Fut>
where
    Fut: Future<Output = Result<HttpResponse>>,
{
    type Output = Fut::Output;

    #[inline]
    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Self::Output> {
        // SAFETY: The handler is in the heap.
        let future = unsafe {
            let ptr = self.future.assume_init_mut();
            Pin::new_unchecked(ptr)
        };
        future.poll(cx)
    }
}

impl<F, Fut> HttpHandler for DynamicHttpHandle<F, Fut>
where
    F: FnMut(HttpHandle) -> Fut,
    Fut: Future<Output = Result<HttpResponse>>,
{
    #[inline]
    fn register(&mut self, handle: HttpHandle) {
        let future = (self.resetter)(handle);
        self.future.write(future);
    }
}

/// A thread-local HTTP handler.
pub struct HttpHandlerInstance {
    handler: *mut dyn HttpHandler,
    pool: HttpHandlerPool,
}

const impl ops::Deref for HttpHandlerInstance {
    type Target = dyn HttpHandler;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: The handler is in the heap.
        unsafe { self.handler.as_ref_unchecked() }
    }
}

const impl ops::DerefMut for HttpHandlerInstance {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: The handler is in the heap.
        unsafe { self.handler.as_mut_unchecked() }
    }
}

impl Future for HttpHandlerInstance {
    type Output = Result<()>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: The handler is in the heap.
        let handler =
            unsafe { Pin::new_unchecked(self.handler.as_mut_unchecked()) };

        match handler.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(HttpResponse { _private: () })) => {
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

impl Drop for HttpHandlerInstance {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: The handler is in the heap.
        let handler = unsafe { Box::from_raw(self.handler) };
        self.pool.push(handler)
    }
}

/// A general HTTP route pattern.
#[derive(Copy)]
#[derive_const(Clone)]
pub struct HttpRoutePattern<'a> {
    path: &'a str,
    method: Option<HttpMethod>,
}

impl<'a> HttpRoutePattern<'a> {
    /// Creates a new [`HttpRoutePattern`] with given static path.
    #[inline]
    pub const fn from_static(path: &'a str) -> Self {
        Self { path, method: None }
    }

    /// Constraints the [`HttpMethod`].
    #[inline]
    pub const fn method(mut self, method: HttpMethod) -> Self {
        self.method = Some(method);
        self
    }
}

/// An owned general HTTP route pattern.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Clone)]
pub struct HttpRoutePatternOwned {
    #[cfg_attr(
        not(any(
            all(feature = "runtime", feature = "std"),
            feature = "serde"
        )),
        expect(
            dead_code,
            reason = "the worker loop rebuilds the borrowed pattern from \
                      this, and that loop is gated to a runtime build"
        )
    )]
    #[cfg_attr(feature = "serde", serde(default))]
    path: String,
    #[cfg_attr(feature = "serde", serde(default))]
    method: Option<HttpMethod>,
}

impl HttpRoutePatternOwned {
    /// Creates a new [`HttpRoutePatternOwned`] with given static path.
    #[inline]
    pub const fn from_static(path: String) -> Self {
        Self { path, method: None }
    }

    /// Constraints the [`HttpMethod`].
    #[inline]
    pub const fn method(mut self, method: HttpMethod) -> Self {
        self.method = Some(method);
        self
    }
}

/// A generic HTTP router.
pub trait HttpRouter {
    /// A unique key.
    type Key;

    /// Registers a new route.
    fn register(
        &mut self,
        key: Self::Key,
        route: HttpRoutePattern<'_>,
        handler: HttpHandlerFactory,
    );

    /// Finds a proper [`HttpHandler`].
    fn select(
        &self,
        route: HttpRoutePattern<'_>,
    ) -> Option<HttpHandlerInstance>;

    /// Unregisters a route.
    fn unregister(&mut self, key: &Self::Key);
}

/// A static HTTP route.
struct StaticHttpRoute {
    pool: HttpHandlerPool,
    path: Regex,
    method: Option<HttpMethod>,
}

impl fmt::Debug for StaticHttpRoute {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticHttpRoute")
            .field("path", &self.path)
            .field("method", &self.method)
            .finish()
    }
}

impl StaticHttpRoute {
    #[inline]
    fn contains(&self, route: HttpRoutePattern<'_>) -> bool {
        self.path.is_match(route.path)
            && self
                .method
                .is_none_or(|method| Some(method) == route.method)
    }
}

/// A static HTTP router.
pub struct StaticHttpRouter<K = u64>(BTreeMap<K, StaticHttpRoute>);

impl<K> fmt::Debug for StaticHttpRouter<K>
where
    K: fmt::Debug,
{
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<K> Default for StaticHttpRouter<K> {
    #[inline]
    fn default() -> Self {
        Self(Default::default())
    }
}

impl<K> HttpRouter for StaticHttpRouter<K>
where
    K: Ord,
{
    type Key = K;

    #[inline]
    fn register(
        &mut self,
        key: Self::Key,
        route: HttpRoutePattern<'_>,
        handler: HttpHandlerFactory,
    ) {
        // Convert
        let HttpRoutePattern { path, method } = route;
        let path = match Regex::new(path) {
            Ok(path) => path,
            Err(_) => return,
        };

        // Unregister an old one
        self.unregister(&key);

        // Register
        let pool = HttpHandlerPool::new(handler);
        let route = StaticHttpRoute { pool, path, method };
        self.0.insert(key, route);
    }

    #[inline]
    fn select(
        &self,
        route: HttpRoutePattern<'_>,
    ) -> Option<HttpHandlerInstance> {
        for pattern in self.0.values() {
            if pattern.contains(route)
                && let Some(instance) = pattern.pool.pop()
            {
                return Some(instance);
            }
        }
        None
    }

    #[inline]
    fn unregister(&mut self, key: &Self::Key) {
        self.0.remove(key);
    }
}

/// An enumeration for supported HTTP connection events.
#[cfg(all(feature = "runtime", feature = "std"))]
#[derive(Clone)]
enum HttpConnectionEvent<K> {
    /// Accepts a new connection.
    Accept {
        fd: RawFd,
        #[cfg(all(feature = "std", feature = "tracing"))]
        timestamp: std::time::Instant,
    },
    /// Registers a route.
    Register {
        key: K,
        route: HttpRoutePatternOwned,
        handler: HttpHandlerFactorySend,
    },
    /// Unregisters a route.
    Unregister { key: K },
    /// Terminates the worker.
    Terminate,
}

#[derive(Default)]
struct HttpConnectionPoolInner<R> {
    handles: Vec<Box<HttpState>>,
    router: R,
}

#[derive(Default)]
struct HttpConnectionPool<R>(Rc<UnsafeCell<HttpConnectionPoolInner<R>>>);

impl<R> Clone for HttpConnectionPool<R> {
    #[inline]
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<R> HttpConnectionPool<R> {
    #[inline]
    fn new(router: R) -> Self {
        Self(Rc::new(UnsafeCell::new(HttpConnectionPoolInner {
            handles: Default::default(),
            router,
        })))
    }

    #[inline]
    fn pop(&self, fd: RawFd) -> Box<HttpState> {
        match self.with(|pool| pool.handles.pop()) {
            Some(mut state) => {
                state.fd = fd;
                state
            }
            None => Box::new(HttpState::new(fd)),
        }
    }

    #[inline]
    fn push(&self, state: Box<HttpState>) {
        self.with(|pool| pool.handles.push(state))
    }

    #[inline]
    fn with<F, FR>(&self, f: F) -> FR
    where
        F: FnOnce(&mut HttpConnectionPoolInner<R>) -> FR,
        FR: 'static,
    {
        // SAFETY: The pool is not thread-safe, thus not shared across threads.
        let pool = unsafe { self.0.as_mut_unchecked() };
        f(pool)
    }
}

impl<R> HttpConnectionPool<R>
where
    R: HttpRouter,
{
    fn handle_many(
        &self,
        fd: RawFd,
        #[cfg(all(feature = "std", feature = "tracing"))]
        timestamp: std::time::Instant,
    ) -> impl Future<Output = ()> + 'static
    where
        R: 'static,
    {
        // create a handle
        let pool = self;
        let state = pool.pop(fd);
        let mut guard = HttpHandleGuard::new(pool, state);

        #[cfg(all(feature = "std", feature = "tracing"))]
        guard.0.set_timestamp(timestamp);

        // define a handler
        async move {
            #[cfg(all(feature = "std", feature = "tracing"))]
            let mut epoch = 0;
            loop {
                #[cfg(all(feature = "std", feature = "tracing"))]
                ::wasm_direct_core::tracing::debug!(
                    "init: elapsed = {:?}",
                    timestamp.elapsed()
                );

                // parse
                match guard.0.parse_request().await {
                    Ok(Some(())) => (),
                    Ok(None) => break,
                    Err(error) => {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to receive a request: {error}"
                        );

                        // terminate
                        if let Err(error) = guard.send_not_found().await {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to send a not-found response: {error}"
                            );
                        }
                        break;
                    }
                }

                #[cfg(all(feature = "std", feature = "tracing"))]
                ::wasm_direct_core::tracing::debug!(
                    "parsed: elapsed = {elapsed:?}, epoch = {epoch}, version = {version}, method = {method}, url = {url}, content-length = {content_length}, remaining = {remaining}",
                    elapsed = timestamp.elapsed(),
                    version = guard.version(),
                    method = guard.method(),
                    url = guard.url(),
                    content_length = guard.0.content_length,
                    remaining = guard
                        .0
                        .content_length
                        .saturating_sub(guard.0.buf.len().to_u64()),
                );

                // handle
                let pool = guard.pool();
                let result = match pool.select(guard.route()) {
                    Some(mut handler) => {
                        // SAFETY: The handle's lifetime is held
                        // by the guard.
                        handler.register(unsafe { guard.handle.clone() });
                        handler.await
                    }
                    None => {
                        #[cfg(feature = "tracing")]
                        ::wasm_direct_core::tracing::warn!("{guard} 404");

                        // terminate
                        if let Err(error) = guard.send_not_found().await {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to send a not-found response: {error}"
                            );
                        }
                        break;
                    }
                };

                #[cfg(all(feature = "std", feature = "tracing"))]
                ::wasm_direct_core::tracing::debug!(
                    "handled: elapsed = {:?}",
                    timestamp.elapsed()
                );

                // handle an error
                if let Err(error) = result {
                    ::wasm_direct_core::tracing::error!(
                        "failed to handle a connection: {error}"
                    );
                }

                // stop if broken
                if guard.0.fd.is_broken() {
                    break;
                }

                // step
                #[cfg(all(feature = "std", feature = "tracing"))]
                {
                    epoch = epoch.wrapping_add(1)
                }
            }
        }
    }

    fn handle_once(&self, fd: RawFd) -> impl Future<Output = ()> + 'static
    where
        R: 'static,
    {
        // create a handle
        let pool = self;
        let state = pool.pop(fd);
        let mut guard = HttpHandleGuard::new(pool, state);

        // define a handler
        async move {
            // parse
            match guard.0.parse_request().await {
                Ok(Some(())) => (),
                Ok(None) => return,
                Err(error) => {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to receive a request: {error}"
                    );

                    // terminate
                    if let Err(error) = guard.send_not_found().await {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to send a not-found response: {error}"
                        );
                    }
                    return;
                }
            }

            // handle
            let pool = guard.pool();
            let result = match pool.select(guard.route()) {
                Some(mut handler) => {
                    // SAFETY: The handle's lifetime is held by the guard.
                    handler.register(unsafe { guard.handle.clone() });
                    handler.await
                }
                None => {
                    // terminate
                    if let Err(error) = guard.send_not_found().await {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to send a not-found response: {error}"
                        );
                    }
                    return;
                }
            };
            if let Err(error) = result {
                ::wasm_direct_core::tracing::error!(
                    "failed to handle a connection: {error}"
                );
            }
        }
    }

    async fn handle_spawned(
        &self,
        fd: OwnedFd,
        #[cfg(all(feature = "std", feature = "tracing"))]
        timestamp: std::time::Instant,
    ) where
        R: 'static,
    {
        // define a handler
        let handle = self.handle_many(
            fd.as_raw_fd(),
            #[cfg(all(feature = "std", feature = "tracing"))]
            timestamp,
        );

        // define a post-handle
        let close = async move {
            // close
            let fd = fd.into_raw_fd();
            if let Err(error) = builtins::pipe::close(fd).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close a connection: {error}"
                );
            }
        };

        // define a future
        let future = async move {
            handle.await;
            #[cfg(all(feature = "std", feature = "tracing"))]
            ::wasm_direct_core::tracing::debug!(
                "handled-all: elapsed = {:?}",
                timestamp.elapsed()
            );

            close.await;
            #[cfg(all(feature = "std", feature = "tracing"))]
            ::wasm_direct_core::tracing::debug!(
                "closed: elapsed = {:?}",
                timestamp.elapsed()
            );
        };

        // spawn
        cfg_select! {
            feature = "runtime" => {
                ::wasm_direct_core::runtime::spawn_local(future);
            }
            _ => future.await,
        }
    }

    #[cfg(all(feature = "runtime", feature = "std"))]
    async fn loop_forever(
        &self,
        tx: ::wasm_direct_core::pipe::TypedRx<HttpConnectionEvent<R::Key>>,
    ) where
        R: 'static,
        R::Key: Send + Unpin,
    {
        while let Ok(entry) = tx.next().await {
            match entry {
                HttpConnectionEvent::Accept {
                    fd,
                    #[cfg(all(feature = "std", feature = "tracing"))]
                    timestamp,
                } => {
                    use wasm_direct_core::fd::FromRawFd;
                    if let Ok(fd) = unsafe { FromRawFd::from_raw_fd(fd) } {
                        self.handle_spawned(
                            fd,
                            #[cfg(all(feature = "std", feature = "tracing"))]
                            timestamp,
                        )
                        .await
                    }
                }
                HttpConnectionEvent::Register {
                    key,
                    route,
                    handler,
                } => {
                    let route = HttpRoutePattern {
                        path: &route.path,
                        method: route.method,
                    };
                    let handler = Box::new(move || handler());
                    self.with(|pool| pool.router.register(key, route, handler))
                }
                HttpConnectionEvent::Unregister { key } => {
                    self.with(|pool| pool.router.unregister(&key))
                }
                HttpConnectionEvent::Terminate => break,
            }
        }
    }

    #[inline]
    fn register_handler(
        &self,
        key: R::Key,
        route: HttpRoutePattern<'_>,
        handler: HttpHandlerFactory,
    ) {
        self.with(|pool| pool.router.register(key, route, handler))
    }

    #[inline]
    fn select(
        &self,
        route: HttpRoutePattern<'_>,
    ) -> Option<HttpHandlerInstance> {
        self.with(|pool| pool.router.select(route))
    }

    #[inline]
    fn unregister_handler(&self, key: &R::Key) {
        self.with(|pool| pool.router.unregister(key))
    }
}

type HttpConnectionPoolRef<R> = cfg_select! {
    feature = "runtime" => { HttpConnectionPool<R> },
    _ => { *const HttpConnectionPool<R> },
};

struct HttpHandleGuard<R> {
    handle: HttpHandle,
    pool: HttpConnectionPoolRef<R>,
}

impl<R> HttpHandleGuard<R> {
    #[inline]
    fn new(pool: &HttpConnectionPool<R>, state: Box<HttpState>) -> Self {
        #[cfg_attr(
            not(feature = "runtime"),
            expect(
                clippy::redundant_field_names,
                reason = "the `pool` arm below yields the binding \
itself once `runtime` stays out, and the field name carries the same \
spelling on both arms"
            )
        )]
        Self {
            handle: HttpHandle(Box::leak(state)),
            pool: cfg_select! {
                feature = "runtime" => pool.clone(),
                _ => pool,
            },
        }
    }

    #[inline]
    const fn pool(&self) -> &HttpConnectionPool<R> {
        cfg_select! {
            feature = "runtime" => &self.pool,
            // SAFETY: The pool is in the closure.
            _ => unsafe { self.pool.as_ref_unchecked() },
        }
    }
}

impl<R> fmt::Display for HttpHandleGuard<R> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{method} {path} {version}",
            method = self.method(),
            path = self.path(),
            version = self.version(),
        )
    }
}

const impl<R> ops::Deref for HttpHandleGuard<R> {
    type Target = HttpHandle;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

const impl<R> ops::DerefMut for HttpHandleGuard<R> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.handle
    }
}

impl<R> Drop for HttpHandleGuard<R> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: The handle is in the heap.
        let handle = unsafe { Box::from_raw(&raw mut *self.0) };
        let pool = self.pool();
        pool.push(handle)
    }
}

/// A simple HTTP server.
pub struct HttpServer<R = StaticHttpRouter> {
    fd: OwnedFd,
    accepted: WorkStream<OwnedFd>,
    pool: HttpConnectionPool<R>,
}

impl<R> fmt::Debug for HttpServer<R> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpServer").field("fd", &self.fd).finish()
    }
}

const impl<R> AsRawFd for HttpServer<R> {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl<R> IntoRawFd for HttpServer<R> {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.fd.into_raw_fd()
    }
}

impl HttpServer {
    /// Creates a new [`HttpServer`] with given arguments.
    #[inline]
    pub async fn bind(addr: SocketAddr, backlog: i32) -> Result<Self> {
        let router = Default::default();
        Self::bind_with_router(addr, backlog, router).await
    }
}

impl<R> HttpServer<R> {
    /// Creates a new [`HttpServer`] with given arguments and router.
    pub async fn bind_with_router(
        addr: SocketAddr,
        backlog: i32,
        router: R,
    ) -> Result<Self> {
        // bind
        let fd = builtins::socket::bind_tcp(addr).await?;

        Self::from_bound_socket(fd, backlog, router).await
    }

    /// Starts accepting on a bound socket in the calling eDMA task.
    // 교시: "전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다."
    pub async fn from_bound_socket(
        fd: OwnedFd,
        backlog: i32,
        router: R,
    ) -> Result<Self> {
        // listen
        {
            let fd = fd.as_raw_fd();
            builtins::socket::listen(fd, backlog).await?
        }

        // accept
        let accepted = {
            let fd = fd.as_raw_fd();
            builtins::socket_stream::accept_multishot(fd).await?
        };

        Ok(Self {
            fd,
            accepted,
            pool: HttpConnectionPool::new(router),
        })
    }
}

impl<R> HttpServer<R>
where
    R: HttpRouter,
{
    /// Accepts a new connection.
    #[inline]
    pub async fn accept(&mut self) -> Result<Option<OwnedFd>> {
        self.accepted.try_next().await
    }

    /// Closes the server.
    #[inline]
    pub async fn close(self) -> Result<()> {
        self.fd.close().await
    }

    /// Accepts and handles a new connection.
    pub async fn handle(&mut self) -> Result<Option<()>>
    where
        R: 'static,
    {
        // accept
        let fd = match self.accept().await? {
            Some(fd) => fd,
            None => return Ok(None),
        };

        // timestamp
        #[cfg(all(feature = "std", feature = "tracing"))]
        let timestamp = std::time::Instant::now();

        // spawn
        self.pool
            .handle_spawned(
                fd,
                #[cfg(all(feature = "std", feature = "tracing"))]
                timestamp,
            )
            .await;

        // complete
        Ok(Some(()))
    }

    /// Accepts and handles multiple connections.
    #[inline]
    pub fn handle_multishot(&mut self) -> impl Stream<Item = Result<()>>
    where
        R: 'static,
    {
        #[stream]
        async move {
            loop {
                match self.handle().await {
                    Ok(Some(())) => yield Ok(()),
                    Ok(None) => break,
                    Err(error) => yield Err(error),
                }
            }
        }
    }

    /// Handles a connection to the end.
    #[inline]
    pub fn handle_raw_many(
        &self,
        fd: RawFd,
        #[cfg(all(feature = "std", feature = "tracing"))]
        timestamp: std::time::Instant,
    ) -> impl Future<Output = ()> + 'static
    where
        R: 'static,
    {
        self.pool.handle_many(
            fd,
            #[cfg(all(feature = "std", feature = "tracing"))]
            timestamp,
        )
    }

    /// Handles a connection once.
    #[inline]
    pub fn handle_raw_once(
        &self,
        fd: RawFd,
    ) -> impl Future<Output = ()> + 'static
    where
        R: 'static,
    {
        self.pool.handle_once(fd)
    }

    /// Handles all incoming connections.
    #[inline]
    pub async fn loop_forever(&mut self)
    where
        R: 'static,
    {
        if let Err(error) = self.try_loop_forever().await {
            ::wasm_direct_core::tracing::error!(
                "failed to handle a connection: {error}"
            );
        }
    }

    /// Registers a new handle.
    #[inline]
    pub fn register<F, FH, Fut>(
        &mut self,
        key: R::Key,
        route: HttpRoutePattern<'_>,
        mut handler: F,
    ) where
        F: FnMut() -> Option<FH> + 'static,
        FH: FnMut(HttpHandle) -> Fut + 'static,
        Fut: Future<Output = Result<HttpResponse>> + 'static,
    {
        let handler = Box::new(move || {
            let resetter = handler()?;
            Some(Box::new(DynamicHttpHandle {
                future: mem::MaybeUninit::uninit(),
                resetter,
            }) as Box<dyn HttpHandler>)
        });

        self.pool.register_handler(key, route, handler)
    }

    /// Tries to handle all incoming connections.
    #[inline]
    pub async fn try_loop_forever(&mut self) -> Result<()>
    where
        R: 'static,
    {
        let stream = self.handle_multishot();
        stream.try_collect::<()>().await
    }

    /// Unregisters a handle.
    #[inline]
    pub fn unregister(&mut self, key: &R::Key) {
        self.pool.unregister_handler(key)
    }
}

/// A simple HTTP server pool builder.
#[cfg(all(feature = "runtime", feature = "std"))]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[derive(Clone, Debug)]
pub struct HttpServerPoolBuilder {
    /// Server bind address
    #[cfg_attr(feature = "clap", arg(long))]
    #[cfg_attr(
        all(debug_assertions, feature = "clap"),
        arg(default_value = "127.0.0.1:9000")
    )]
    #[cfg_attr(
        all(feature = "clap", not(debug_assertions)),
        arg(default_value = "0.0.0.0:9000")
    )]
    pub addr: SocketAddr,

    /// Server bind backlog
    #[cfg_attr(feature = "clap", arg(long, default_value_t = 128))]
    pub backlog: i32,

    /// Maximal local worker threads.
    #[cfg_attr(feature = "clap", command(flatten))]
    pub pool: ::wasm_direct_core::thread::pool::PoolBuilder,
}

#[cfg(all(feature = "runtime", feature = "std"))]
impl HttpServerPoolBuilder {
    /// Creates a new [`HttpServerPool`].
    #[cfg_attr(feature = "tracing", ::wasm_direct_core::tracing::instrument(
        level = Level::INFO,
        fields(self = ?self),
        err(Display),
    ))]
    pub async fn build<R>(self) -> Result<HttpServerPool<R>>
    where
        R: HttpRouter + Default + 'static,
        R::Key: Send + Unpin,
    {
        let Self {
            addr,
            backlog,
            pool,
        } = self;

        // bind
        let fd = builtins::socket::bind_tcp(addr).await?;

        // listen
        {
            let fd = fd.as_raw_fd();
            builtins::socket::listen(fd, backlog).await?
        }

        // spawn workers
        let workers = pool
            .build(move |args| async move {
                let router = R::default();
                let pool = HttpConnectionPool::new(router);
                pool.loop_forever(args.signal).await;
                Ok(())
            })
            .await?;

        Ok(HttpServerPool {
            fd,
            route: PhantomData,
            workers,
        })
    }
}

/// A simple HTTP server pool.
#[cfg(all(feature = "runtime", feature = "std"))]
pub struct HttpServerPool<R = StaticHttpRouter>
where
    R: HttpRouter,
{
    fd: OwnedFd,
    route: PhantomData<R>,
    workers: ::wasm_direct_core::thread::pool::ThreadPool<
        HttpConnectionEvent<R::Key>,
    >,
}

#[cfg(all(feature = "runtime", feature = "std"))]
impl<R> HttpServerPool<R>
where
    R: HttpRouter,
    R::Key: Clone + Send + Unpin,
{
    /// Closes the server pool.
    #[inline]
    pub async fn close(self) -> Result<()> {
        // terminate
        let event = HttpConnectionEvent::Terminate;
        self.workers.broadcast(&event).await?;

        // close
        self.fd.close().await
    }

    /// Handles all incoming connections.
    pub async fn loop_forever(&self) -> Result<()> {
        // accept
        let mut accepted = {
            let fd = self.fd.as_raw_fd();
            builtins::socket_stream::accept_multishot(fd).await?
        };

        // loadbalance
        while let Some(fd) = accepted.try_next().await? {
            // timestamp
            #[cfg(all(feature = "std", feature = "tracing"))]
            let timestamp = std::time::Instant::now();

            let fd = fd.into_raw_fd();
            let event = HttpConnectionEvent::Accept {
                fd,
                #[cfg(all(feature = "std", feature = "tracing"))]
                timestamp,
            };
            self.workers.send(event).await?
        }
        Ok(())
    }

    /// Registers a new handle.
    #[inline]
    pub async fn register<F, FH, Fut>(
        &self,
        key: R::Key,
        route: HttpRoutePatternOwned,
        handler: F,
    ) -> Result<()>
    where
        F: Fn() -> Option<FH> + Send + Sync + 'static,
        FH: FnMut(HttpHandle) -> Fut + 'static,
        Fut: Future<Output = Result<()>> + 'static,
    {
        let handler = Arc::new(move || {
            let mut handler = handler()?;
            let resetter = move |handle: HttpHandle| {
                let future = handler(handle);
                async move {
                    future.await?;
                    Ok(HttpResponse { _private: () })
                }
            };
            Some(Box::new(DynamicHttpHandle {
                future: mem::MaybeUninit::uninit(),
                resetter,
            }) as Box<dyn HttpHandler>)
        });

        let event = HttpConnectionEvent::Register {
            key,
            route,
            handler,
        };
        self.workers.broadcast(&event).await
    }

    /// Unregisters a handle.
    #[inline]
    pub async fn unregister(&self, key: R::Key) -> Result<()> {
        let event = HttpConnectionEvent::Unregister { key };
        self.workers.broadcast(&event).await
    }
}
