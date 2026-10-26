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

// Complete each HTTP exchange at its declared body length. Upgraded streams
// retain their byte stream until either peer closes the connection.
#[cfg(feature = "server")]
pub async fn forward(
    channel: &crate::session::Channel,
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
