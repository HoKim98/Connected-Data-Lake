//! HTTP request heads retain the controller's own API and authentication.

use alloc::{format, string::String, vec::Vec};
use wasm_direct_core::{builtins, error::ErrorKind, fd::RawFd, result::Result};

use crate::consts;

pub struct Head {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub tail: Vec<u8>,
}

impl Head {
    pub async fn read(fd: RawFd) -> Result<Self> {
        let mut bytes = Vec::new();
        loop {
            if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                if end + 4 > consts::HEADER_BYTES {
                    return Err(ErrorKind::InvalidData.into());
                }
                let mut headers =
                    [httparse::EMPTY_HEADER; consts::HEADER_COUNT];
                let mut request = httparse::Request::new(&mut headers);
                request
                    .parse(&bytes[..end + 4])
                    .map_err(|_| ErrorKind::InvalidData)?;
                return Ok(Self {
                    method: request
                        .method
                        .ok_or(ErrorKind::InvalidData)?
                        .into(),
                    path: request.path.ok_or(ErrorKind::InvalidData)?.into(),
                    headers: request
                        .headers
                        .iter()
                        .map(|header| {
                            Ok((
                                header.name.into(),
                                core::str::from_utf8(header.value)?.into(),
                            ))
                        })
                        .collect::<Result<_>>()?,
                    tail: bytes[end + 4..].to_vec(),
                });
            }
            if bytes.len() >= consts::HEADER_BYTES {
                return Err(ErrorKind::InvalidData.into());
            }
            if builtins::socket::recv(
                fd,
                &mut bytes,
                consts::CHUNK_BYTES as u64,
                true,
            )
            .await?
                == 0
            {
                return Err(ErrorKind::UnexpectedEof.into());
            }
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn encode(&self, path: &str) -> Vec<u8> {
        let upgrade = self
            .header("Upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        let mut text = format!("{} {path} HTTP/1.1\r\n", self.method);
        for (name, value) in &self.headers {
            if !name.eq_ignore_ascii_case("Connection") {
                text.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        text.push_str(if upgrade {
            "Connection: Upgrade\r\n\r\n"
        } else {
            "Connection: close\r\n\r\n"
        });
        let mut bytes = text.into_bytes();
        bytes.extend_from_slice(&self.tail);
        bytes
    }
}

pub async fn response(fd: RawFd, status: u16, body: &[u8]) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    builtins::socket::send_exact(head.as_bytes(), fd).await?;
    builtins::socket::send_exact(body, fd).await
}

// 교시: "그리고 릴레이 연결도 계속 끊기고, 새로고침하면 릴레이 연결도 안 되기도
// 한다." Each HTTP upload owns exactly its request body and completes its
// socket read.
#[cfg(feature = "server")]
pub async fn upload(
    channel: &crate::session::Channel<impl wasm_direct_core::fd::AsRawFd>,
    fd: RawFd,
    head: &Head,
) -> Result<()> {
    if let Some(length) = head.header("Content-Length") {
        let length = length
            .parse::<usize>()
            .map_err(|_| ErrorKind::InvalidData)?;
        let mut remaining = length.saturating_sub(head.tail.len());
        while remaining != 0 {
            let mut bytes = Vec::new();
            let count = builtins::socket::recv(
                fd,
                &mut bytes,
                remaining.min(consts::CHUNK_BYTES) as u64,
                true,
            )
            .await? as usize;
            if count == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            remaining -= count;
            channel.send(bytes).await?;
        }
        return Ok(());
    }
    if !head.header("Transfer-Encoding").is_some_and(|value| {
        value
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    }) {
        return Ok(());
    }
    let mut bytes = head.tail.clone();
    let mut remaining = 0;
    let mut trailers = false;
    loop {
        loop {
            if remaining != 0 {
                let count = remaining.min(bytes.len());
                bytes.drain(..count);
                remaining -= count;
                if remaining != 0 {
                    break;
                }
            }
            if trailers {
                if bytes.starts_with(b"\r\n")
                    || bytes.windows(4).any(|part| part == b"\r\n\r\n")
                {
                    return Ok(());
                }
                break;
            }
            match httparse::parse_chunk_size(&bytes)
                .map_err(|_| ErrorKind::InvalidData)?
            {
                httparse::Status::Complete((end, length)) => {
                    bytes.drain(..end);
                    trailers = length == 0;
                    if !trailers {
                        remaining = usize::try_from(length)
                            .ok()
                            .and_then(|length| length.checked_add(2))
                            .ok_or(ErrorKind::InvalidData)?;
                    }
                }
                httparse::Status::Partial => break,
            }
        }
        if bytes.len() >= consts::HEADER_BYTES {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut part = Vec::new();
        if builtins::socket::recv(
            fd,
            &mut part,
            consts::CHUNK_BYTES as u64,
            true,
        )
        .await?
            == 0
        {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        bytes.extend_from_slice(&part);
        channel.send(part).await?;
    }
}

// Complete each HTTP exchange at its declared body length. Upgraded streams
// retain their byte stream until either peer closes the connection.
#[cfg(feature = "server")]
pub async fn forward(
    channel: &crate::session::Channel<impl wasm_direct_core::fd::AsRawFd>,
    fd: RawFd,
    method: &str,
) -> Result<()> {
    let mut bytes = Vec::new();
    let (end, mut remaining) = loop {
        let Some(part) = channel.recv().await? else {
            if bytes.is_empty() {
                return response(
                    fd,
                    502,
                    b"{\"error\":\"controller_unavailable\"}",
                )
                .await;
            }
            return Err(ErrorKind::UnexpectedEof.into());
        };
        bytes.extend_from_slice(&part);
        let mut headers = [httparse::EMPTY_HEADER; consts::HEADER_COUNT];
        let mut response = httparse::Response::new(&mut headers);
        match response.parse(&bytes).map_err(|_| ErrorKind::InvalidData)? {
            httparse::Status::Complete(end) => {
                let status = response.code.ok_or(ErrorKind::InvalidData)?;
                let upgraded = status == 101;
                let length = if method == "HEAD" || [204, 304].contains(&status)
                {
                    Some(0)
                } else if upgraded {
                    None
                } else {
                    response
                        .headers
                        .iter()
                        .find(|header| {
                            header.name.eq_ignore_ascii_case("Content-Length")
                        })
                        .map(|header| -> Result<usize> {
                            core::str::from_utf8(header.value)?
                                .parse::<usize>()
                                .map_err(|_| ErrorKind::InvalidData.into())
                        })
                        .transpose()?
                };
                let mut head = format!(
                    "HTTP/1.1 {status} {}\r\n",
                    response.reason.unwrap_or("Response")
                );
                for header in response.headers.iter() {
                    if upgraded
                        || !header.name.eq_ignore_ascii_case("Connection")
                    {
                        head.push_str(&format!(
                            "{}: {}\r\n",
                            header.name,
                            core::str::from_utf8(header.value)?
                        ));
                    }
                }
                if !upgraded {
                    head.push_str("Connection: close\r\n");
                }
                head.push_str("\r\n");
                builtins::socket::send_exact(head.as_bytes(), fd).await?;
                break (end, length);
            }
            httparse::Status::Partial
                if bytes.len() >= consts::HEADER_BYTES =>
            {
                return Err(ErrorKind::InvalidData.into());
            }
            httparse::Status::Partial => (),
        }
    };
    bytes.drain(..end);
    loop {
        let count = remaining.map_or(bytes.len(), |left| left.min(bytes.len()));
        builtins::socket::send_exact(&bytes[..count], fd).await?;
        if let Some(left) = remaining.as_mut() {
            *left -= count;
            if *left == 0 {
                return Ok(());
            }
        }
        match channel.recv().await? {
            Some(part) => bytes = part,
            None if remaining.is_none() => return Ok(()),
            None => return Err(ErrorKind::UnexpectedEof.into()),
        }
    }
}
