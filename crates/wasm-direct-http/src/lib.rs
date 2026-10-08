#![cfg_attr(
    all(feature = "runtime", feature = "std", feature = "tracing"),
    feature(macro_attr)
)]
#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_convert)]
#![feature(const_default)]
#![feature(const_destruct)]
#![feature(const_index)]
#![feature(const_iter)]
#![feature(const_option_ops)]
#![feature(const_result_trait_fn)]
#![feature(const_trait_impl)]
#![feature(const_try)]
#![feature(coroutines)]
#![feature(derive_const)]
#![feature(int_from_ascii)]
#![feature(proc_macro_hygiene)]
#![feature(stmt_expr_attributes)]
#![feature(unsafe_cell_access)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod client;
#[cfg(any(feature = "serde-urlencoded", feature = "serde-xml"))]
mod codec;
#[cfg(feature = "graphql")]
pub mod graphql;
mod h1;
mod server;
mod url;
pub mod wire;

use alloc::vec::Vec;
use core::{
    ffi::c_void,
    fmt::{self, NumBuffer},
    marker::Destruct,
    mem, ops,
    pin::pin,
};

use bytes::{Buf as _, Bytes, BytesMut};
use futures_async_stream::stream;
use httparse::Header;
use wasm_direct_core::{
    buf::{Buf, BufMut},
    builtins,
    error::{Error, bail, error},
    fd::{AsRawFd, RawFd},
    futures::{Stream, StreamExt as _},
    primitive::{Primitive, SignedPrimitive, U64Primitive},
    result::Result,
};
// Re-exports
#[cfg(feature = "macros")]
pub use wasm_direct_http_bindgen::attribute_offload as offload;

pub use self::{client::*, h1::Http1Spec, server::*, url::Url};

const CHUNK_SIZE: usize = 1 << 16; // 65536
const DEFAULT_HOST: &str = "localhost";
const MAX_HEADERS: usize = 128;

/// A generic HTTP header map.
pub const trait HeaderMap<'a>: Copy {
    fn get_bytes(self, key: &str) -> Option<&'a [u8]>;

    #[inline]
    fn get_str(self, key: &str) -> Option<&'a str> {
        let value = self.get_bytes(key)?;
        str::from_utf8(value).ok()
    }
}

/// A set of supported HTTP methods.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Debug)]
#[derive_const(Clone, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum HttpMethod {
    #[default]
    UNKNOWN,
    DELETE,
    GET,
    HEAD,
    OPTIONS,
    PATCH,
    POST,
    PUT,
}

impl fmt::Display for HttpMethod {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl ::core::str::FromStr for HttpMethod {
    type Err = Error;

    #[inline]
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "DELETE" => Ok(Self::DELETE),
            "GET" => Ok(Self::GET),
            "HEAD" => Ok(Self::HEAD),
            "OPTIONS" => Ok(Self::OPTIONS),
            "PATCH" => Ok(Self::PATCH),
            "POST" => Ok(Self::POST),
            "PUT" => Ok(Self::PUT),
            _ => bail!(InvalidInput, "invalid HTTP method: {s}"),
        }
    }
}

impl HttpMethod {
    /// Returns a [`str`].
    #[inline]
    const fn as_str(&self) -> &str {
        match self {
            Self::UNKNOWN => "UNKNOWN",
            Self::DELETE => "DELETE",
            Self::GET => "GET",
            Self::HEAD => "HEAD",
            Self::OPTIONS => "OPTIONS",
            Self::PATCH => "PATCH",
            Self::POST => "POST",
            Self::PUT => "PUT",
        }
    }
}

/// A set of supported HTTP schemes.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Debug)]
#[derive_const(Clone, Default)]
#[repr(u8)]
pub enum HttpScheme {
    #[default]
    Http,
}

impl fmt::Display for HttpScheme {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl HttpScheme {
    #[inline]
    const fn as_str(&self) -> &str {
        match self {
            Self::Http => "http",
        }
    }
}

/// A set of supported HTTP versions.
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[derive(Copy, Debug)]
#[derive_const(Clone, Default)]
#[repr(u8)]
pub enum HttpVersion {
    #[default]
    Unknown,
    Http10,
    Http11,
}

impl fmt::Display for HttpVersion {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl HttpVersion {
    #[inline]
    const fn as_str(&self) -> &str {
        match self {
            Self::Unknown => "HTTP/UNKNOWN",
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }
}

/// An option of supported HTTP transfer encodings.
#[derive(Copy, Debug)]
#[derive_const(Clone, Default, PartialEq, Eq)]
#[repr(C)]
struct HttpTransferEncoding {
    chunked: bool,
}

/// A set of supported HTTP status codes.
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
#[repr(u16)]
enum HttpStatusCode {
    BadRequest = 400,
    // Unauthorized = 401,
    Forbidden = 403,
    NotFound = 404,
    Conflict = 409,
    ContentTooLarge = 413,
    TooManyRequests = 429,
    InternalServerError = 500,
    NotImplemented = 501,
    BadGateway = 502,
    GatewayTimeout = 504,
    InsufficientStorage = 507,
    LoopDetected = 508,
}

const impl From<HttpStatusCode> for u16 {
    #[inline]
    fn from(value: HttpStatusCode) -> Self {
        // SAFETY: The value is aligned by `u16`.
        unsafe { mem::transmute(value) }
    }
}

#[derive(Debug)]
#[repr(C)]
struct HttpBuf<T = usize> {
    slice: [u8; CHUNK_SIZE],
    len: T,
}

const impl<T> Default for HttpBuf<T>
where
    T: [const] Primitive,
{
    #[inline]
    fn default() -> Self {
        Self {
            slice: [0; CHUNK_SIZE],
            len: T::ZERO,
        }
    }
}

impl<T> HttpBuf<T> {
    #[inline]
    const fn as_uninit_mut(&mut self) -> *mut c_void
    where
        T: [const] Primitive,
    {
        unsafe { self.as_mut_ptr().byte_add(self.len()).cast::<c_void>() }
    }

    #[inline]
    const fn assume_filled(&mut self, new: usize)
    where
        T: [const] Primitive,
    {
        self.len = self.len.saturating_add(T::from_usize_or_max(new))
    }

    #[inline]
    const fn available(&self) -> usize
    where
        T: [const] Primitive,
    {
        self.slice.len() - self.len()
    }

    #[inline]
    const fn clear(&mut self)
    where
        T: [const] Primitive,
    {
        self.len = T::ZERO
    }

    #[inline]
    const fn extend_from_slice(&mut self, src: &[u8])
    where
        T: [const] Primitive,
    {
        let offset = self.len();
        let new = src.len();
        self.slice[offset..][..new].copy_from_slice(src);
        self.assume_filled(new)
    }

    #[inline]
    const fn len(&self) -> usize
    where
        T: [const] Primitive,
    {
        unsafe { self.len.to_usize_unchecked() }
    }

    #[inline]
    const fn push(&mut self, byte: u8)
    where
        T: [const] Primitive,
    {
        let offset = self.len();
        self.slice[offset] = byte;
        self.assume_filled(1)
    }

    #[inline]
    const fn set_len(&mut self, len: T)
    where
        T: [const] Destruct,
    {
        self.len = len
    }
}

const impl<T> Buf for HttpBuf<T>
where
    T: [const] Primitive,
{
    type Item = u8;

    #[inline]
    fn as_ptr(&self) -> *const Self::Item {
        self.slice.as_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        unsafe { self.len.to_usize_unchecked() }
    }
}

const impl<T> BufMut for HttpBuf<T>
where
    T: [const] Primitive,
{
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.slice.as_mut_ptr()
    }
}

#[derive(Copy, Debug)]
#[derive_const(Clone, Default, PartialEq, Eq)]
#[repr(C)]
struct HttpBufSlice<T = usize> {
    ptr: T,
    len: T,
}

impl<T> HttpBufSlice<T> {
    #[inline]
    const fn null() -> Self
    where
        T: [const] Primitive,
    {
        Self {
            ptr: T::ZERO,
            len: T::ZERO,
        }
    }

    #[inline]
    const fn get_bytes(self, buf: &HttpBuf<T>) -> Option<&[u8]>
    where
        T: [const] Primitive,
    {
        // Do nothing if the pointer refers to the null (0).
        if self.ptr == T::ZERO {
            return None;
        }

        // SAFETY: Valid pointer
        Some(unsafe { self.get_bytes_unchecked(buf) })
    }

    /// # Safety
    ///
    /// The pointer must be valid.
    #[inline]
    const unsafe fn get_bytes_unchecked(self, buf: &HttpBuf<T>) -> &[u8]
    where
        T: [const] Primitive,
    {
        let ptr = unsafe { self.ptr.to_usize_unchecked() };
        let len = unsafe { self.len.to_usize_unchecked() };
        &buf.slice[ptr..][..len]
    }

    /// # Safety
    ///
    /// The bytes must be valid ASCII-US.
    #[inline]
    const unsafe fn get_str(self, buf: &HttpBuf<T>) -> Option<&str>
    where
        T: [const] Primitive,
    {
        let bytes = self.get_bytes(buf)?;
        Some(unsafe { str::from_utf8_unchecked(bytes) })
    }

    /// # Safety
    ///
    /// The pointer must be valid.
    /// The bytes must be valid ASCII-US.
    #[inline]
    const unsafe fn get_str_unchecked(self, buf: &HttpBuf<T>) -> &str
    where
        T: [const] Primitive,
    {
        let bytes = unsafe { self.get_bytes_unchecked(buf) };
        unsafe { str::from_utf8_unchecked(bytes) }
    }
}

impl HttpBufSlice {
    #[inline]
    const fn cast<U>(self) -> HttpBufSlice<U>
    where
        U: [const] Primitive,
    {
        let Self { ptr, len } = self;
        HttpBufSlice {
            ptr: U::from_usize_or_max(ptr),
            len: U::from_usize_or_max(len),
        }
    }
}

#[derive(Copy, Debug)]
#[derive_const(Clone, Default, PartialEq, Eq)]
#[repr(C)]
struct HttpHeader<T = usize> {
    /// The name portion of a header.
    ///
    /// A header name must be valid ASCII-US, so it's safe to store as a
    /// `&str`.
    name: HttpBufSlice<T>,

    /// The value portion of a header.
    ///
    /// While headers **should** be ASCII-US, the specification allows for
    /// values that may not be, and so the value is stored as bytes.
    value: HttpBufSlice<T>,
}

/// One of the header names a parse acts on.
///
/// A field name is compared without regard to case, because HTTP field names
/// are case-insensitive and a peer spells them whichever way it likes. The
/// bytes in the buffer are left as the peer sent them, so a reader that walks
/// [`HttpHeaderMap`] sees the name it was given.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CoreHeader {
    ContentLength,
    Host,
    TransferEncoding,
}

impl CoreHeader {
    /// Answers which core header `name` spells, and `None` where it spells
    /// none of them.
    fn of(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("content-length") {
            Some(Self::ContentLength)
        } else if name.eq_ignore_ascii_case("host") {
            Some(Self::Host)
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            Some(Self::TransferEncoding)
        } else {
            None
        }
    }
}

impl HttpHeader {
    #[inline]
    const fn cast<U>(self) -> HttpHeader<U>
    where
        U: [const] Primitive,
    {
        let Self { name, value } = self;
        HttpHeader {
            name: name.cast(),
            value: value.cast(),
        }
    }
}

/// A map of [`::httparse::Header`].
#[derive(Copy)]
#[derive_const(Clone)]
pub struct HttpHeaderMap<'a, T> {
    state: &'a HttpState<T>,
}

const impl<'a, T> IntoIterator for HttpHeaderMap<'a, T>
where
    T: [const] Primitive,
{
    type IntoIter = HttpHeaderIter<'a, T>;
    type Item = Header<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        HttpHeaderIter {
            state: self.state,
            pos: T::ZERO,
        }
    }
}

impl<'a, T> HeaderMap<'a> for HttpHeaderMap<'a, T>
where
    T: Primitive,
{
    #[inline]
    fn get_bytes(self, key: &str) -> Option<&'a [u8]> {
        self.into_iter()
            .find(|header| header.name.eq_ignore_ascii_case(key))
            .map(move |header| header.value)
    }
}

/// An iterator of [`::httparse::Header`].
pub struct HttpHeaderIter<'a, T> {
    state: &'a HttpState<T>,
    pos: T,
}

impl<'a, T> Iterator for HttpHeaderIter<'a, T>
where
    T: Primitive,
{
    type Item = Header<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Do nothing if there is no more headers left.
        if self.pos >= self.state.headers_length {
            return None;
        }

        // Step
        let pos = self.pos.to_usize_or_max();
        self.pos = self.pos.saturating_add(T::ONE);

        // Inspect
        let HttpHeader { name, value } = self.state.headers[pos];

        // Return
        // SAFETY: Valid header slice
        unsafe {
            let buf = &self.state.buf;
            Some(::httparse::Header {
                name: name.get_str_unchecked(buf),
                value: value.get_bytes_unchecked(buf),
            })
        }
    }
}

/// A simple HTTP state.
#[derive(Debug)]
#[repr(C)]
struct HttpState<T = usize, S = Http1Spec<T>> {
    buf: HttpBuf<T>,
    fd: RawFd,
    spec: S,
    // formatters & parser
    buf_u16: NumBuffer<u16>,
    buf_u64: NumBuffer<u64>,
    // tracing
    #[cfg(all(feature = "std", feature = "tracing"))]
    timestamp: ::std::time::Instant,
}

impl<T> Default for HttpState<T>
where
    T: Primitive,
{
    #[inline]
    fn default() -> Self {
        Self::new(RawFd::MINUS_ONE)
    }
}

const impl<T, S> ops::Deref for HttpState<T, S> {
    type Target = S;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.spec
    }
}

const impl<T, S> ops::DerefMut for HttpState<T, S> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.spec
    }
}

impl<T> HttpState<T> {
    #[inline]
    fn new(fd: RawFd) -> Self
    where
        T: Primitive,
    {
        Self {
            buf: Default::default(),
            fd,
            spec: Default::default(),
            // formatters & parser
            buf_u16: NumBuffer::new(),
            buf_u64: NumBuffer::new(),
            // tracing
            #[cfg(all(feature = "std", feature = "tracing"))]
            timestamp: ::std::time::Instant::now(),
        }
    }

    #[inline]
    fn assert_not_broken(&self) -> Result<()> {
        // Do nothing if the pipe was already broken.
        if !self.fd.is_broken() {
            Ok(())
        } else {
            Err(error!(BrokenPipe, "broken connection"))
        }
    }

    /// Returns an HTTP host.
    #[inline]
    const fn host(&self) -> &str
    where
        T: [const] Primitive,
    {
        self.spec.host(&self.buf)
    }

    #[inline]
    const fn is_handle(&self) -> bool
    where
        T: [const] Primitive,
    {
        self.payload_offset != T::ZERO
    }

    /// Returns a path, including the query string.
    #[inline]
    const fn path(&self) -> &str
    where
        T: [const] Primitive,
    {
        self.spec.path(&self.buf)
    }

    /// Returns a current payload buffer.
    #[inline]
    const fn take_payload(&mut self) -> &[u8]
    where
        T: [const] Primitive,
    {
        // consume
        let offset = self.payload_offset;
        let len = self.buf.len.to_usize_or_max();
        self.buf.set_len(offset);

        // take
        let buf = &self.buf.slice[offset.to_usize_or_max()..len];
        self.spec.payload_used =
            self.spec.payload_used.saturating_add(buf.len().to_u64());
        buf
    }

    #[inline]
    const fn regard_broken(&mut self) {
        self.fd = -1
    }

    #[cfg(all(feature = "std", feature = "tracing"))]
    #[inline]
    const fn set_timestamp(&mut self, timestamp: ::std::time::Instant) {
        self.timestamp = timestamp
    }
}

impl<T> HttpState<T>
where
    T: Primitive,
{
    /// Downloads a body into a buffer. If part of the buffer is consumed, the
    /// remainder is returned.
    #[inline]
    async fn body(&mut self) -> Result<Vec<u8>> {
        // fill in the `chunk` buffer
        if self.chunk_mode.chunked {
            let mut body = Vec::new();
            let mut chunks = pin!(self.byte_chunks());
            while let Some(chunk) = chunks.next().await {
                body.extend_from_slice(&chunk?);
            }
            return Ok(body);
        }

        // create a new buffer
        let remaining = self.payload_remaining();
        let mut buf = Vec::<u8>::with_capacity(remaining.to_usize_or_max());

        // consume the cached buffer ahead
        buf.extend_from_slice(self.take_payload());

        // inspect
        let remaining = self.payload_remaining();
        if remaining == 0 {
            return Ok(buf);
        }

        // fill in the buffer
        let src = self.fd;
        let dst = &mut buf;
        let count = remaining;
        let nonblock = false;
        let recv = match builtins::socket::recv(src, dst, count, nonblock).await
        {
            Ok(count) => count,
            Err(error) => {
                self.regard_broken();
                return Err(error);
            }
        };
        if recv < count {
            self.regard_broken();
            return Err(error!(BrokenPipe, "insufficient HTTP body"));
        }
        self.payload_used = self.payload_used.saturating_add(recv);

        // complete
        Ok(buf)
    }

    /// Downloads thread-safe chunks as a stream. If part of the buffer is
    /// consumed, the remainder is returned. A `Content-Length` body is emitted
    /// verbatim; chunk framing is parsed only for a chunked transfer.
    ///
    /// The command does not handle the connection lifetime. All content is
    /// assumed to be downloaded.
    fn byte_chunks(&mut self) -> impl Stream<Item = Result<Bytes>> + use<T> {
        const HEADER_SIZE_MIN: u64 = 84; // 0;chunk-signature=<hash+base64:64>\r\n

        const TRAILING: &[u8; 2] = b"\r\n";
        const TRAILING_SIZE: usize = TRAILING.len();

        // create a new buffer
        let remaining = self.payload_remaining();
        let chunked = self.chunk_mode.chunked;
        let capacity = if chunked {
            remaining
        } else {
            remaining.min(const { CHUNK_SIZE.to_u64() })
        };
        let mut buf = BytesMut::with_capacity(capacity.to_usize_or_max());

        // consume the cached buffer ahead
        buf.extend_from_slice(self.take_payload());

        // detach
        let fd = self.fd;
        let content_length = self.content_length();
        let mut payload_used = self.payload_used;
        self.payload_used = self.content_length();

        #[stream]
        async move {
            if !chunked {
                let mut remaining =
                    match content_length.checked_sub(payload_used) {
                        Some(remaining) => remaining,
                        None => {
                            yield Err(error!(
                                InvalidData,
                                "Invalid HTTP body stream",
                            ));
                            return;
                        }
                    };

                if !buf.is_empty() {
                    yield Ok(buf.split().freeze());
                }

                while remaining != 0 {
                    let count = remaining.min(const { CHUNK_SIZE.to_u64() });
                    let recv =
                        match builtins::socket::recv(fd, &mut buf, count, true)
                            .await
                        {
                            Ok(0) => {
                                yield Err(error!(
                                    UnexpectedEof,
                                    "incomplete Content-Length HTTP body",
                                ));
                                return;
                            }
                            Ok(recv) => recv,
                            Err(error) => {
                                yield Err(error);
                                return;
                            }
                        };
                    remaining -= recv;
                    payload_used = payload_used.saturating_add(recv);
                    yield Ok(buf.split().freeze());
                }
                return;
            }

            let content_length = match content_length {
                0 => u64::MAX, // unsized
                size => size,  // sized
            };
            loop {
                // parse a chunk
                match ::httparse::parse_chunk_size(&buf) {
                    Ok(::httparse::Status::Complete((offset, 0))) => {
                        buf.advance(offset);
                        loop {
                            // handle the `last` chunk
                            if buf.starts_with(TRAILING)
                                || buf
                                    .windows(4)
                                    .any(|tail| tail == b"\r\n\r\n")
                            {
                                return;
                            }

                            // validate the chunk size
                            if buf.len() >= CHUNK_SIZE {
                                yield Err(error!(
                                    InvalidData,
                                    "HTTP trailers are too large"
                                ));
                                return;
                            }

                            // receive all remaining payload
                            let src = fd;
                            let dst = &mut buf;
                            let count = 1024;
                            let nonblock = true;
                            match builtins::socket::recv(
                                src, dst, count, nonblock,
                            )
                            .await
                            {
                                Ok(0) => {
                                    yield Err(error!(
                                        UnexpectedEof,
                                        "incomplete HTTP trailers"
                                    ));
                                    return;
                                }
                                Ok(_) => {}
                                Err(error) => {
                                    yield Err(error);
                                    return;
                                }
                            }
                        }
                    }
                    Ok(::httparse::Status::Complete((offset, len))) => {
                        // fill more
                        let end = offset
                            .to_u64()
                            .saturating_add(len)
                            .saturating_add(const { TRAILING_SIZE.to_u64() });
                        if let Some(remaining) =
                            end.checked_sub(buf.len().to_u64())
                            && remaining > 0
                        {
                            let src = fd;
                            let dst = &mut buf;
                            let count = remaining;
                            let nonblock = false;
                            let recv = match builtins::socket::recv(
                                src, dst, count, nonblock,
                            )
                            .await
                            {
                                Ok(count) => count,
                                Err(error) => {
                                    yield Err(error!(
                                        BrokenPipe,
                                        "insufficient HTTP chunk: {error}"
                                    ));
                                    return;
                                }
                            };
                            if recv < count {
                                yield Err(error!(
                                    UnexpectedEof,
                                    "incomplete HTTP chunk"
                                ));
                                return;
                            }
                            payload_used = payload_used.saturating_add(recv);
                        }

                        // validate the trailing code
                        let chunk = &buf[offset..end.to_usize_or_max()];
                        if !chunk.ends_with(TRAILING) {
                            yield Err(error!(
                                InvalidData,
                                "Invalid HTTP chunk trailing",
                            ));
                            return;
                        }

                        // yield
                        buf.advance(offset);
                        let chunk = buf.split_to(len.to_usize_or_max());
                        yield Ok(chunk.freeze());

                        // consume
                        buf.advance(TRAILING_SIZE);
                        continue;
                    }
                    Ok(::httparse::Status::Partial) => {
                        // no-op
                    }
                    Err(::httparse::InvalidChunkSize) => {
                        yield Err(error!(
                            InvalidData,
                            "Invalid HTTP chunk size",
                        ));
                        return;
                    }
                }

                // inspect
                let remaining = match content_length.checked_sub(payload_used) {
                    Some(0) => return,
                    Some(count) => count,
                    None => {
                        yield Err(error!(
                            InvalidData,
                            "Invalid HTTP chunk stream",
                        ));
                        return;
                    }
                };

                // fill in the buffer
                let src = fd;
                let dst = &mut buf;
                let count = remaining.min(const {
                    HEADER_SIZE_MIN.strict_add(TRAILING_SIZE.to_u64())
                });
                let nonblock = true;
                let recv =
                    match builtins::socket::recv(src, dst, count, nonblock)
                        .await
                    {
                        Ok(0) => {
                            yield Err(error!(
                                UnexpectedEof,
                                "incomplete chunked HTTP body"
                            ));
                            break;
                        }
                        Ok(count) => count,
                        Err(error) => {
                            yield Err(error);
                            return;
                        }
                    };
                payload_used = payload_used.saturating_add(recv);
            }
        }
    }

    /// Downloads chunks as a stream. If part of the buffer is consumed, the
    /// remainder is returned.
    fn chunks(&mut self) -> impl Stream<Item = Result<&[u8]>> {
        const HEADER_SIZE_MIN: u64 = 84; // 0;chunk-signature=<hash+base64:64>\r\n

        const TRAILING: &[u8; 2] = b"\r\n";
        const TRAILING_SIZE: usize = TRAILING.len();

        // create a new buffer
        let remaining = self.payload_remaining();
        let mut buf = Vec::<u8>::with_capacity(remaining.to_usize_or_max());

        // consume the cached buffer ahead
        buf.extend_from_slice(self.take_payload());

        #[stream]
        async move {
            loop {
                // parse a chunk
                match ::httparse::parse_chunk_size(&buf) {
                    Ok(::httparse::Status::Complete((_, 0))) => return,
                    Ok(::httparse::Status::Complete((offset, len))) => {
                        // fill more
                        let end = offset
                            .to_u64()
                            .saturating_add(len)
                            .saturating_add(const { TRAILING_SIZE.to_u64() });
                        if let Some(remaining) =
                            end.checked_sub(buf.len().to_u64())
                            && remaining > 0
                        {
                            let src = self.fd;
                            let dst = &mut buf;
                            let count = remaining;
                            let nonblock = false;
                            let recv = match builtins::socket::recv(
                                src, dst, count, nonblock,
                            )
                            .await
                            {
                                Ok(count) => count,
                                Err(error) => {
                                    self.regard_broken();
                                    yield Err(error!(
                                        BrokenPipe,
                                        "insufficient HTTP chunk: {error}"
                                    ));
                                    return;
                                }
                            };
                            if recv < count {
                                self.regard_broken();
                                return;
                            }
                            self.payload_used =
                                self.payload_used.saturating_add(recv);
                        }

                        // validate the trailing code
                        let chunk = &buf[offset..end.to_usize_or_max()];
                        if !chunk.ends_with(TRAILING) {
                            yield Err(error!(
                                InvalidData,
                                "Invalid HTTP chunk trailing",
                            ));
                            return;
                        }

                        // SAFETY: The lifetime was bound to this closure.
                        let chunk = unsafe {
                            mem::transmute::<&[u8], &[u8]>(
                                &chunk[..len.to_usize_or_max()],
                            )
                        };

                        // yield
                        yield Ok(chunk);

                        // consume
                        debug_assert!(buf.len().to_u64() >= end);
                        if buf.len().to_u64() == end {
                            buf.clear();
                        } else {
                            buf.drain(..end.to_usize_or_max());
                        }
                    }
                    Ok(::httparse::Status::Partial) => {
                        // no-op
                    }
                    Err(::httparse::InvalidChunkSize) => {
                        yield Err(error!(
                            InvalidData,
                            "Invalid HTTP chunk size",
                        ));
                        return;
                    }
                }

                // inspect
                let remaining = match self
                    .content_length()
                    .checked_sub(self.payload_used)
                {
                    Some(0) => return,
                    Some(count) => count,
                    None => {
                        yield Err(error!(
                            InvalidData,
                            "Invalid HTTP chunk stream",
                        ));
                        return;
                    }
                };

                // fill in the buffer
                let src = self.fd;
                let dst = &mut buf;
                let count = remaining.min(const {
                    HEADER_SIZE_MIN.strict_add(TRAILING_SIZE.to_u64())
                });
                let nonblock = true;
                let recv =
                    match builtins::socket::recv(src, dst, count, nonblock)
                        .await
                    {
                        Ok(0) => break,
                        Ok(count) => count,
                        Err(error) => {
                            self.regard_broken();
                            yield Err(error);
                            return;
                        }
                    };
                self.payload_used = self.payload_used.saturating_add(recv);
            }
        }
    }

    /// Downloads a body into a buffer and drops it.
    #[inline]
    async fn drop_body(&mut self) -> Result<()> {
        self.take_payload();
        while let Some(remaining) =
            self.content_length().checked_sub(self.payload_used)
            && remaining > 0
        {
            // fill in the buffer
            let src = self.fd;
            let dst = self.buf.as_uninit_mut();
            let count = self.buf.available().to_u64().min(remaining);
            let nonblock = false;
            let recv = match unsafe {
                builtins::socket::recv_raw(src, dst, count, nonblock).await
            } {
                Ok(count) => count,
                Err(error) => {
                    self.regard_broken();
                    return Err(error);
                }
            };
            if recv < count {
                self.regard_broken();
                return Err(error!(BrokenPipe, "insufficient HTTP body"));
            }
            self.payload_used = self.payload_used.saturating_add(recv);
        }
        debug_assert_eq!(self.content_length(), self.payload_used);

        // complete
        Ok(())
    }

    async fn parse_request(&mut self) -> Result<Option<()>>
    where
        T: 'static,
    {
        let Self {
            buf,
            fd,
            spec:
                Http1Spec {
                    // headers
                    headers,
                    headers_length,
                    content_length,
                    host,
                    path,
                    // metadata
                    method,
                    version,
                    // body
                    chunk_mode,
                    payload_offset,
                    payload_used,
                    ..
                },
            // formatters & parser
            ..
        } = self;

        // reset
        buf.clear();
        *chunk_mode = Default::default();
        *content_length = 0;
        *host = HttpBufSlice::null();
        *payload_used = 0;

        // create a parser
        let mut headers_buf = [::httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = ::httparse::Request::new(&mut headers_buf);

        // parse
        loop {
            // fill in the buffer
            let src = *fd;
            let dst = buf.as_uninit_mut();
            let count = buf.available().to_u64();
            let nonblock = true;
            let recv = match unsafe {
                builtins::socket::recv_raw(src, dst, count, nonblock).await
            } {
                Ok(count) => count,
                Err(error) => {
                    self.regard_broken();
                    break Err(error);
                }
            };
            buf.assume_filled(recv.to_usize_or_max());

            // SAFETY: These values are owned by the state.
            let buf =
                unsafe { mem::transmute::<&mut HttpBuf<T>, &HttpBuf<T>>(buf) };
            let base_ptr = buf.as_ptr().expose_provenance();
            let abs_to_rel = |pos: usize| pos - base_ptr;

            // try parse
            match request.parse(buf.as_slice()) {
                Ok(::httparse::Status::Partial) => {
                    if recv == 0 {
                        // EOF
                        if buf.is_empty() {
                            break Ok(None);
                        } else {
                            self.regard_broken();
                            break Err(error!(
                                UnexpectedEof,
                                "incomplete HTTP request"
                            ));
                        }
                    } else {
                        // MORE
                        continue;
                    }
                }
                Ok(::httparse::Status::Complete(pos)) => {
                    // parse version
                    *version = match request.version {
                        Some(0) => HttpVersion::Http10,
                        Some(1) | None => HttpVersion::Http11,
                        _ => HttpVersion::Unknown,
                    };

                    // parse path
                    *path = match request.path {
                        Some(path) => HttpBufSlice {
                            ptr: T::from_usize_or_max(abs_to_rel(
                                path.as_ptr().expose_provenance(),
                            )),
                            len: T::from_usize_or_max(path.len()),
                        },
                        None => HttpBufSlice::null(),
                    };

                    // parse method
                    *method = match request.method {
                        Some(name) => name.parse().unwrap_or_default(),
                        None => HttpMethod::GET,
                    };

                    // store headers
                    *headers_length =
                        T::from_usize_or_max(request.headers.len());

                    // collect the headers
                    for (index, header) in request.headers.iter().enumerate() {
                        headers[index] = HttpHeader {
                            name: HttpBufSlice {
                                ptr: T::from_usize_or_max(abs_to_rel(
                                    header.name.as_ptr().expose_provenance(),
                                )),
                                len: T::from_usize_or_max(header.name.len()),
                            },
                            value: HttpBufSlice {
                                ptr: T::from_usize_or_max(abs_to_rel(
                                    header.value.as_ptr().expose_provenance(),
                                )),
                                len: T::from_usize_or_max(header.value.len()),
                            },
                        };

                        match CoreHeader::of(header.name) {
                            Some(CoreHeader::ContentLength) => {
                                if let Ok(value) =
                                    u64::from_ascii_bytes(header.value)
                                {
                                    *content_length = value;
                                }
                            }
                            Some(CoreHeader::Host) => {
                                if let Ok(value) = str::from_utf8(header.value)
                                {
                                    *host = HttpBufSlice {
                                        ptr: T::from_usize_or_max(abs_to_rel(
                                            value.as_ptr().expose_provenance(),
                                        )),
                                        len: T::from_usize_or_max(value.len()),
                                    };
                                }
                            }
                            Some(CoreHeader::TransferEncoding) => {
                                if matches!(header.value, b"chunked") {
                                    chunk_mode.chunked = true;
                                }
                            }
                            None => {}
                        }
                    }

                    // validate the content length
                    *payload_offset = T::from_usize_or_max(pos);
                    if buf.len().to_u64()
                        > pos.to_u64().saturating_add(*content_length)
                    {
                        self.regard_broken();
                        break Err(error!(
                            InvalidInput,
                            "invalid content length"
                        ));
                    }

                    // complete parsing
                    break Ok(Some(()));
                }
                Err(error) => {
                    self.regard_broken();
                    break Err(error!(
                        InvalidInput,
                        "invalid HTTP request: {error}"
                    ));
                }
            }
        }
    }

    async fn parse_response(&mut self) -> Result<u16>
    where
        T: 'static,
    {
        let Self {
            buf,
            fd,
            spec:
                Http1Spec {
                    // headers
                    headers,
                    headers_length,
                    content_length,
                    // metadata
                    version,
                    // body
                    chunk_mode,
                    payload_offset,
                    payload_used,
                    ..
                },
            // formatters & parser
            ..
        } = self;

        // reset
        buf.clear();
        *chunk_mode = Default::default();
        *content_length = 0;
        *payload_used = 0;

        // create a parser
        let mut headers_buf = [::httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut response = ::httparse::Response::new(&mut headers_buf);

        // parse
        loop {
            // fill in the buffer
            let src = *fd;
            let dst = buf.as_uninit_mut();
            let count = buf.available().to_u64();
            let nonblock = true;
            let recv = match unsafe {
                builtins::socket::recv_raw(src, dst, count, nonblock).await
            } {
                Ok(count) => count,
                Err(error) => {
                    self.regard_broken();
                    break Err(error);
                }
            };
            buf.assume_filled(recv.to_usize_or_max());

            // SAFETY: These values are owned by the state.
            let buf =
                unsafe { mem::transmute::<&mut HttpBuf<T>, &HttpBuf<T>>(buf) };
            let base_ptr = buf.as_ptr().expose_provenance();
            let abs_to_rel = |pos: usize| pos - base_ptr;

            // try parse
            match response.parse(buf.as_slice()) {
                Ok(::httparse::Status::Partial) => {
                    if recv == 0 {
                        // EOF
                        self.regard_broken();
                        break Err(error!(
                            UnexpectedEof,
                            "incomplete HTTP response"
                        ));
                    } else {
                        // MORE
                        continue;
                    }
                }
                Ok(::httparse::Status::Complete(pos)) => {
                    // parse version
                    *version = match response.version {
                        Some(0) => HttpVersion::Http10,
                        Some(1) | None => HttpVersion::Http11,
                        _ => HttpVersion::Unknown,
                    };

                    // store headers
                    *headers_length =
                        T::from_usize_or_max(response.headers.len());

                    // collect the core headers
                    for (index, header) in response.headers.iter().enumerate() {
                        headers[index] = HttpHeader {
                            name: HttpBufSlice {
                                ptr: T::from_usize_or_max(abs_to_rel(
                                    header.name.as_ptr().expose_provenance(),
                                )),
                                len: T::from_usize_or_max(header.name.len()),
                            },
                            value: HttpBufSlice {
                                ptr: T::from_usize_or_max(abs_to_rel(
                                    header.value.as_ptr().expose_provenance(),
                                )),
                                len: T::from_usize_or_max(header.value.len()),
                            },
                        };

                        match CoreHeader::of(header.name) {
                            Some(CoreHeader::ContentLength) => {
                                if let Ok(value) =
                                    u64::from_ascii_bytes(header.value)
                                {
                                    *content_length = value;
                                }
                            }
                            Some(CoreHeader::TransferEncoding) => {
                                if matches!(header.value, b"chunked") {
                                    chunk_mode.chunked = true;
                                }
                            }
                            Some(CoreHeader::Host) | None => {}
                        }
                    }

                    // validate the content length
                    *payload_offset = T::from_usize_or_max(pos);
                    if !chunk_mode.chunked
                        && buf.len().to_u64()
                            > pos.to_u64().saturating_add(*content_length)
                    {
                        self.regard_broken();
                        break Err(error!(
                            InvalidInput,
                            "invalid content length"
                        ));
                    }

                    // complete parsing
                    break Ok(response.code.unwrap_or_default());
                }
                Err(error) => {
                    self.regard_broken();
                    break Err(error!(
                        InvalidInput,
                        "invalid HTTP response: {error}"
                    ));
                }
            }
        }
    }

    /// Sends a given data.
    #[inline]
    async fn send_buf<B>(&self, src: B) -> Result<()>
    where
        B: Buf<Item = u8>,
    {
        self.assert_not_broken()?;

        if !src.is_empty() {
            let dst = self.fd;
            let count = src.len().to_u64();
            let nonblock = false;
            builtins::socket::send(src, dst, count, nonblock).await?;
        }
        Ok(())
    }
}

/// An uninitialized lazy HTTP handle.
#[repr(transparent)]
pub struct LazyHttpHandle<T = usize>(HttpState<T>);

impl<T> Default for LazyHttpHandle<T>
where
    T: Primitive,
{
    #[inline]
    fn default() -> Self {
        Self(Default::default())
    }
}

impl<T> LazyHttpHandle<T> {
    /// Creates a new [`HttpHandle`] without validating the inner values.
    ///
    /// # Safety
    ///
    /// The output handle's lifetime must be shorter than `self`.
    #[inline]
    pub const unsafe fn assume_init(&mut self) -> HttpHandle<T> {
        HttpHandle(unsafe {
            mem::transmute::<&mut HttpState<T>, &mut HttpState<T>>(&mut self.0)
        })
    }

    /// Copies the given [`HttpHandle`] value.
    ///
    /// # Safety
    ///
    /// The output handle's lifetime must be shorter than `self`.
    pub const unsafe fn clone_from(
        &mut self,
        handle: &mut HttpHandle,
    ) -> HttpHandle<T>
    where
        T: [const] Primitive,
    {
        let src = &mut *handle.0;
        let dst = &mut self.0;

        // buf
        dst.buf.clear();
        dst.buf.extend_from_slice(src.buf.as_slice());
        dst.fd = src.fd;

        // headers
        let mut index = 0;
        while index < src.headers_length {
            dst.headers[index] = src.headers[index].cast();
            index += 1;
        }
        dst.headers_length = T::from_usize_or_max(src.headers_length);
        dst.content_length = src.content_length;
        dst.host = src.host.cast();
        dst.path = src.path.cast();

        // metadata
        dst.method = src.method;
        dst.scheme = src.scheme;
        dst.version = src.version;

        // body
        dst.chunk_mode = src.chunk_mode;
        dst.payload_offset = T::from_usize_or_max(src.payload_offset);
        dst.payload_used = src.payload_used;

        // SAFETY: The data is ready.
        unsafe { self.assume_init() }
    }
}

#[cfg(test)]
mod tests {
    use crate::CoreHeader;

    #[test]
    fn every_core_header_name_answers_its_own_kind() {
        assert_eq!(
            CoreHeader::of("content-length"),
            Some(CoreHeader::ContentLength)
        );
        assert_eq!(CoreHeader::of("host"), Some(CoreHeader::Host));
        assert_eq!(
            CoreHeader::of("transfer-encoding"),
            Some(CoreHeader::TransferEncoding)
        );
    }

    #[test]
    fn a_core_header_name_answers_the_same_kind_in_any_case() {
        for name in ["Content-Length", "CONTENT-LENGTH", "cOnTeNt-LeNgTh"] {
            assert_eq!(
                CoreHeader::of(name),
                Some(CoreHeader::ContentLength),
                "{name}"
            );
        }
        for name in ["Host", "HOST", "hOsT"] {
            assert_eq!(CoreHeader::of(name), Some(CoreHeader::Host), "{name}");
        }
        for name in ["Transfer-Encoding", "TRANSFER-ENCODING"] {
            assert_eq!(
                CoreHeader::of(name),
                Some(CoreHeader::TransferEncoding),
                "{name}"
            );
        }
    }

    #[test]
    fn a_name_that_is_not_a_core_header_answers_none() {
        for name in [
            "",
            "accept",
            "contentlength",
            "content-lengt",
            "content-lengths",
            "x-content-length",
            "hosts",
            "transfer-encodings",
        ] {
            assert_eq!(CoreHeader::of(name), None, "{name}");
        }
    }

    #[test]
    fn a_content_length_value_parses_as_a_decimal_count() {
        assert_eq!(u64::from_ascii_bytes(b"0".as_slice()), Ok(0));
        assert_eq!(u64::from_ascii_bytes(b"1234".as_slice()), Ok(1234));
        assert_eq!(
            u64::from_ascii_bytes(b"18446744073709551615".as_slice()),
            Ok(u64::MAX)
        );
    }

    #[test]
    fn a_content_length_value_that_is_not_a_decimal_count_is_refused() {
        for value in [
            b"".as_slice(),
            b" 12".as_slice(),
            b"12a".as_slice(),
            b"-1".as_slice(),
            b"18446744073709551616".as_slice(),
        ] {
            assert!(u64::from_ascii_bytes(value).is_err(), "{value:?}");
        }
    }
}
