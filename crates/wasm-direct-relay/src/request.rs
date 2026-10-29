use alloc::{format, string::String, vec::Vec};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::AsRawFd,
    futures::{self, TryStreamExt},
    result::Result,
};
use wasm_direct_http::HttpHandle;

use crate::{
    config::Config,
    consts,
    wire::{self, Request},
};

enum Route {
    Register(String),
    List,
    Forward(String, String),
}

fn token(handle: &HttpHandle, maximum: usize) -> Option<String> {
    let mut values = handle
        .headers()
        .into_iter()
        .filter(|header| header.name.eq_ignore_ascii_case("Authorization"));
    let value = core::str::from_utf8(values.next()?.value).ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("Bearer")
        && !token.is_empty()
        && token.len() <= maximum)
        .then(|| token.into())
}

fn key(value: &str, maximum: usize) -> Result<String> {
    let mut bytes = Vec::new();
    let mut input = value.bytes();
    while let Some(byte) = input.next() {
        let byte = if byte == b'%' {
            let high = input.next().and_then(|b| char::from(b).to_digit(16));
            let low = input.next().and_then(|b| char::from(b).to_digit(16));
            u8::try_from(
                high.ok_or(ErrorKind::InvalidInput)? * 16
                    + low.ok_or(ErrorKind::InvalidInput)?,
            )
            .map_err(|_| ErrorKind::InvalidInput)?
        } else {
            byte
        };
        bytes.push(byte);
        if bytes.len() > maximum {
            return Err(ErrorKind::InvalidInput.into());
        }
    }
    if bytes.is_empty() {
        return Err(ErrorKind::InvalidInput.into());
    }
    String::from_utf8(bytes).map_err(|_| ErrorKind::InvalidInput.into())
}

fn route(handle: &HttpHandle, maximum: usize) -> Result<Option<Route>> {
    let path = handle.path();
    if path == consts::LIST && handle.method().to_string() == "GET" {
        return Ok(Some(Route::List));
    }
    if let Some(value) = path.strip_prefix(consts::LOCAL) {
        if value.contains('/') || handle.method().to_string() != "GET" {
            return Ok(None);
        }
        return Ok(Some(Route::Register(key(value, maximum)?)));
    }
    if let Some(value) = path.strip_prefix(consts::REMOTE) {
        let (value, suffix) = value.split_once('/').unwrap_or((value, ""));
        let mut target = format!("/{suffix}");
        if let Some(query) = handle.query_str() {
            target.push('?');
            target.push_str(query);
        }
        return Ok(Some(Route::Forward(key(value, maximum)?, target)));
    }
    Ok(None)
}

pub async fn reply(handle: HttpHandle, status: u16, body: &[u8]) -> Result<()> {
    let mut response = handle.response(status).await?;
    response.append_header("Content-Type", "application/json");
    response.append_header("Cache-Control", "no-store");
    response.append_header("Connection", "close");
    if status == consts::HTTP_UNAUTHORIZED {
        response.append_header("WWW-Authenticate", "Bearer");
    }
    response.body(body).await?;
    Ok(())
}

// 교시: "token 의 의미와 보안 및 수명은 Ops 가 관리한다."
// This owner receives an opaque namespace. Every application route uses
// the same Authorization header, including OPTIONS and unknown paths.
pub async fn handle(handle: HttpHandle) -> Result<()> {
    let config = Config::read().await?;
    let Some(token) = token(&handle, config.max_token_bytes) else {
        return reply(
            handle,
            consts::HTTP_UNAUTHORIZED,
            b"{\"error\":\"bearer_required\"}",
        )
        .await;
    };
    let route = match route(&handle, config.max_key_bytes) {
        Ok(Some(route)) => route,
        Ok(None) => return reply(handle, consts::HTTP_NOT_FOUND, b"{}").await,
        Err(_) => {
            return reply(
                handle,
                consts::HTTP_BAD_REQUEST,
                b"{\"error\":\"key_required\"}",
            )
            .await;
        }
    };
    dispatch(handle, &config, token, route).await
}

use alloc::string::ToString;

async fn dispatch(
    mut handle: HttpHandle,
    config: &Config,
    token: String,
    route: Route,
) -> Result<()> {
    let socket = builtins::socket::connect_tcp(config.owner).await?;
    let fd = socket.as_raw_fd();
    let result = async {
        match route {
            Route::List => {
                wire::send(fd, &Request::List { token }).await?;
                let mut keys = Vec::<String>::new();
                loop {
                    let key = wire::recv_bytes(fd).await?;
                    if key.is_empty() {
                        break;
                    }
                    keys.push(serde_json::from_slice(&key)?);
                }
                reply(handle, consts::HTTP_OK, &serde_json::to_vec(&keys)?)
                    .await
            }
            Route::Register(key) => {
                let request_fd = handle.as_raw_fd();
                let websocket = handle.upgrade_ws().await?;
                // The gateway descriptor stays borrowed until the resident
                // guest completes its session and all pending eDMA receives.
                wire::send(
                    fd,
                    &Request::Register {
                        token,
                        key,
                        fd: request_fd,
                    },
                )
                .await?;
                let _: bool = wire::recv(fd).await?;
                let _ = websocket.close().await;
                Ok(())
            }
            Route::Forward(key, target) => {
                let websocket =
                    handle.get_header_first("Upgrade").is_some_and(|value| {
                        value.eq_ignore_ascii_case("websocket")
                    });
                let chunked = handle
                    .get_header_first("Transfer-Encoding")
                    .is_some_and(|value| {
                        value
                            .split(',')
                            .any(|v| v.trim().eq_ignore_ascii_case("chunked"))
                    });
                let mut head =
                    format!("{} {target} HTTP/1.1\r\n", handle.method())
                        .into_bytes();
                for header in handle.headers() {
                    if !header.name.eq_ignore_ascii_case("Connection") {
                        head.extend_from_slice(header.name.as_bytes());
                        head.extend_from_slice(b": ");
                        head.extend_from_slice(header.value);
                        head.extend_from_slice(b"\r\n");
                    }
                }
                head.extend_from_slice(if websocket {
                    b"Connection: Upgrade\r\n\r\n"
                } else {
                    b"Connection: close\r\n\r\n"
                });
                wire::send(
                    fd,
                    &Request::Forward {
                        token,
                        key,
                        fd: handle.as_raw_fd(),
                        head,
                        websocket,
                    },
                )
                .await?;
                let status: u16 = wire::recv(fd).await?;
                if status != consts::HTTP_OK {
                    return reply(handle, status, b"{}").await;
                }
                let chunks = handle.byte_chunks();
                futures::pin_mut!(chunks);
                while let Some(chunk) = chunks.try_next().await? {
                    if chunked {
                        let mut bytes =
                            format!("{:x}\r\n", chunk.len()).into_bytes();
                        bytes.extend_from_slice(&chunk);
                        bytes.extend_from_slice(b"\r\n");
                        wire::send_bytes(fd, &bytes).await?;
                    } else {
                        wire::send_bytes(fd, &chunk).await?;
                    }
                }
                if chunked {
                    wire::send_bytes(fd, b"0\r\n\r\n").await?;
                }
                if websocket {
                    // The native endpoint's HTTP upgrade travels through DATA.
                    // Subsequent client frames remain byte-for-byte intact.
                    loop {
                        let mut bytes = Vec::new();
                        let read = builtins::socket::recv(
                            handle.as_raw_fd(),
                            &mut bytes,
                            u64::try_from(consts::CHUNK_BYTES)
                                .map_err(|_| ErrorKind::InvalidInput)?,
                            true,
                        )
                        .await?;
                        if read == 0 {
                            break;
                        }
                        wire::send_bytes(fd, &bytes).await?;
                    }
                }
                wire::send_bytes(fd, &[]).await?;
                let _: bool = wire::recv(fd).await?;
                Ok(())
            }
        }
    }
    .await;
    let closed = socket.close().await;
    result.and(closed)
}
