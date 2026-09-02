use alloc::vec::Vec;
use core::{fmt, net::SocketAddr};

use wasm_direct_core::{
    buf::Buf,
    builtins,
    fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd},
    primitive::U64Primitive,
    result::Result,
};

use crate::{HttpMethod, HttpState, HttpVersion};

/// A simple HTTP client.
pub struct HttpClient {
    fd: OwnedFd,
    state: HttpState,
}

impl fmt::Debug for HttpClient {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient").field("fd", &self.fd).finish()
    }
}

const impl AsRawFd for HttpClient {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl IntoRawFd for HttpClient {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.fd.into_raw_fd()
    }
}

impl HttpClient {
    /// Connects to the HTTP server.
    #[inline]
    pub async fn connect(addr: SocketAddr) -> Result<Self> {
        // connect
        let fd = builtins::socket::connect_tcp(addr).await?;
        let state = HttpState::new(fd.as_raw_fd());

        // complete
        Ok(Self { fd, state })
    }

    /// Closes the client.
    #[inline]
    pub async fn close(self) -> Result<()> {
        self.fd.close().await
    }
}

impl HttpClient {
    /// Creates a `POST` request.
    pub fn post<'a>(&'a mut self, path: &str) -> HttpRequestBuilder<'a> {
        // clear the headers
        self.state.headers_length = 0;
        self.state.content_length = 0;

        // clear the buffer
        let buf = &mut self.state.buf;
        buf.clear();

        // HTTP: method
        let method = HttpMethod::POST;
        buf.extend_from_slice(method.as_str().as_bytes());
        buf.push(b' ');

        // HTTP: path
        buf.extend_from_slice(path.as_bytes());
        buf.push(b' ');

        // HTTP: version
        let version = HttpVersion::Http11;
        buf.extend_from_slice(version.as_str().as_bytes());
        buf.extend_from_slice(b"\r\n");

        // header: host
        buf.extend_from_slice(b"Connection");
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(b"Keep-Alive");
        buf.extend_from_slice(b"\r\n");

        HttpRequestBuilder {
            state: &mut self.state,
            host: "",
        }
    }
}

pub struct HttpRequestBuilder<'a> {
    state: &'a mut HttpState,
    host: &'a str,
}

impl<'a> HttpRequestBuilder<'a> {
    /// Appends the headers to the buffer.
    #[inline]
    fn append_headers(&mut self) {
        // format the numeric values
        let buf = &mut self.state.buf_u64;
        let length = self.state.spec.content_length.format_into(buf).as_bytes();

        // header: content-length
        self.state.buf.extend_from_slice(b"Content-Length");
        self.state.buf.extend_from_slice(b": ");
        self.state.buf.extend_from_slice(length);
        self.state.buf.extend_from_slice(b"\r\n");

        // header: host
        let host = self.host;
        if !host.is_empty() {
            self.state.buf.extend_from_slice(b"Host");
            self.state.buf.extend_from_slice(b": ");
            self.state.buf.extend_from_slice(host.as_bytes());
            self.state.buf.extend_from_slice(b"\r\n");
        }

        // complete header section
        self.state.buf.extend_from_slice(b"\r\n");
    }

    /// Sends an HTTP response with body.
    pub async fn body<B>(mut self, body: B) -> Result<HttpRequest<'a>>
    where
        B: Buf<Item = u8>,
    {
        // header: content-length
        self.set_content_length(body.len().to_u64());
        self.append_headers();

        // copy to the buffer if the body is small
        if self.state.buf.available() >= body.len() {
            // append body
            let buf = &mut self.state.buf;
            buf.extend_from_slice(body.as_slice());

            // send all at once
            self.flush().await?;

            // complete
            return Ok(self.into_request());
        }

        // send buf
        self.flush().await?;

        // send body
        self.state.send_buf(body).await?;

        // complete
        Ok(self.into_request())
    }

    /// Flushes the buffer.
    #[inline]
    async fn flush(&mut self) -> Result<()> {
        self.state.send_buf(self.state.buf.as_slice()).await
    }

    #[inline]
    const fn into_request(self) -> HttpRequest<'a> {
        HttpRequest(self.state)
    }

    /// Sends an HTTP response without body.
    #[inline]
    pub async fn send(mut self) -> Result<HttpRequest<'a>> {
        // header: content-length
        self.append_headers();

        // send buf
        self.flush().await?;

        // complete
        Ok(self.into_request())
    }

    /// Sets a `Content-Length` header.
    #[inline]
    pub const fn set_content_length(&mut self, content_length: u64) {
        self.state.content_length = content_length
    }
}

/// A simple HTTP request.
pub struct HttpRequest<'a>(&'a mut HttpState);

impl fmt::Debug for HttpRequest<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest").finish()
    }
}

impl<'a> HttpRequest<'a> {
    /// Downloads a body into a buffer. If part of the buffer is consumed, the
    /// remainder is returned.
    #[inline]
    pub async fn body(mut self) -> Result<Vec<u8>> {
        self.parse().await?;
        self.0.body().await
    }

    #[inline]
    async fn parse(&mut self) -> Result<()> {
        self.0.parse_response().await
    }
}
