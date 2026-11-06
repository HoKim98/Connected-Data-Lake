use alloc::{format, string::String, vec::Vec};
use core::{cell::Cell, time::Duration};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::AsRawFd,
    futures::{self, TryStreamExt},
    path::PathBuf,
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
    Handoff(String),
    List,
    Forward(String, String),
}

// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
fn token(handle: &HttpHandle, maximum: usize) -> Option<String> {
    let mut values = handle.headers().into_iter().filter(|header| {
        header.name.eq_ignore_ascii_case(consts::AUTHORIZATION)
    });
    let value = core::str::from_utf8(values.next()?.value).ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case(consts::BEARER)
        && !token.is_empty()
        && token.len() <= maximum)
        .then(|| token.into())
}

fn key(value: &str, maximum: usize) -> Result<String> {
    let mut bytes = Vec::new();
    let mut input = value.bytes();
    while let Some(byte) = input.next() {
        let byte = if byte == b'%' {
            let high = input
                .next()
                .and_then(|b| char::from(b).to_digit(consts::HEX_RADIX));
            let low = input
                .next()
                .and_then(|b| char::from(b).to_digit(consts::HEX_RADIX));
            u8::try_from(
                high.ok_or(ErrorKind::InvalidInput)? * consts::HEX_RADIX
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
    if path == consts::LIST && handle.method().to_string() == consts::GET {
        return Ok(Some(Route::List));
    }
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    if path == consts::LIST && handle.method().to_string() == consts::POST {
        let value = handle
            .query_str()
            .and_then(|query| query.strip_prefix(consts::HANDOFF_QUERY))
            .ok_or(ErrorKind::InvalidInput)?;
        return Ok(Some(Route::Handoff(key(value, maximum)?)));
    }
    if let Some(value) = path.strip_prefix(consts::LOCAL) {
        if value.contains('/') || handle.method().to_string() != consts::GET {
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
    response.append_header(consts::CONTENT_TYPE, consts::JSON);
    response.append_header(consts::CACHE_CONTROL, consts::NO_STORE);
    // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시 부하
    // 요청에서도 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
    // A completed JSON control response keeps its HTTP transport reusable.
    if status == consts::HTTP_UNAUTHORIZED {
        response.append_header(consts::AUTHENTICATE, consts::BEARER);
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
            consts::BEARER_REQUIRED,
        )
        .await;
    };
    let route = match route(&handle, config.max_key_bytes) {
        Ok(Some(route)) => route,
        Ok(None) => {
            return reply(handle, consts::HTTP_NOT_FOUND, consts::EMPTY_REPLY)
                .await;
        }
        Err(_) => {
            return reply(
                handle,
                consts::HTTP_BAD_REQUEST,
                consts::KEY_REQUIRED,
            )
            .await;
        }
    };
    // 교시: "릴레이 서버는 원격데스크톱 등 고부하 연산을 맡을 수 없다.
    // 관련 접속은 HTTP 405 로 우선 처리한다."
    if let Route::Forward(_, target) = &route {
        let path = target.split('?').next().unwrap_or(target);
        if config.data_path.iter().any(|prefix| {
            path == prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        }) {
            return reply(
                handle,
                consts::HTTP_METHOD_NOT_ALLOWED,
                consts::EMPTY_REPLY,
            )
            .await;
        }
    }
    dispatch(handle, token, route).await
}

use alloc::string::ToString;

async fn dispatch(
    mut handle: HttpHandle,
    token: String,
    route: Route,
) -> Result<()> {
    // 교시: "Relay 는 항상 20 쓰레드에서 60초간 무한한 동시 부하 요청에서도
    // 90% 가 30ms 내에, 99% 가 60ms 내에, 최악의 경우가 240ms 내에"
    let socket = builtins::socket::connect_unix(&PathBuf::try_from(
        consts::OWNER_SOCKET,
    )?)
    .await?;
    let fd = socket.as_raw_fd();
    let result = async {
        match route {
            Route::Handoff(key) => {
                wire::send(fd, &Request::Handoff { token, key }).await?;
                let submitted: bool = wire::recv(fd).await?;
                reply(
                    handle,
                    if submitted {
                        consts::HTTP_OK
                    } else {
                        consts::HTTP_NOT_FOUND
                    },
                    consts::EMPTY_REPLY,
                )
                .await
            }
            Route::List => {
                wire::send(fd, &Request::List { token }).await?;
                // 교시: "20 쓰레드에서 60초간 무한한 동시 부하 요청에서도
                // 90% 가 10ms 내에, 99% 가 20ms 내에, 최악의 경우가 80ms
                // 내에 반응할 수 있도록 실시간성을 보장해라."
                let keys: Vec<String> = wire::recv(fd).await?;
                reply(handle, consts::HTTP_OK, &serde_json::to_vec(&keys)?)
                    .await
            }
            Route::Register(key) => {
                let request_fd = handle.as_raw_fd();
                // 교시: "이후, 해당 컨트롤러는 콘솔의 릴레이 서버에 등록된다."
                // Commit the registration before acknowledging its upgrade.
                // The predecessor can retain requests until this successor
                // is discoverable through the committed namespace.
                wire::send(
                    fd,
                    &Request::Register {
                        token,
                        key,
                        fd: request_fd,
                    },
                )
                .await?;
                let published: bool = wire::recv(fd).await?;
                if !published {
                    return reply(
                        handle,
                        consts::HTTP_UNAVAILABLE,
                        consts::EMPTY_REPLY,
                    )
                    .await;
                }
                let websocket = handle.upgrade_ws().await?;
                wire::send(fd, &true).await?;
                // The gateway descriptor stays borrowed until the resident
                // guest completes its session and all pending eDMA receives.
                let _: bool = wire::recv(fd).await?;
                let _ = websocket.close().await;
                Ok(())
            }
            Route::Forward(key, target) => {
                let websocket =
                    handle.get_header_first(consts::UPGRADE).is_some_and(
                        |value| value.eq_ignore_ascii_case(consts::WEBSOCKET),
                    );
                let chunked = handle
                    .get_header_first(consts::TRANSFER_ENCODING)
                    .is_some_and(|value| {
                        value.split(',').any(|v| {
                            v.trim().eq_ignore_ascii_case(consts::CHUNKED)
                        })
                    });
                let mut head = format!(
                    "{} {target} {}{}",
                    handle.method(),
                    consts::HTTP_VERSION,
                    consts::LINE_END
                )
                .into_bytes();
                for header in handle.headers() {
                    if !header.name.eq_ignore_ascii_case(consts::CONNECTION) {
                        head.extend_from_slice(header.name.as_bytes());
                        head.extend_from_slice(consts::HEADER_SEPARATOR);
                        head.extend_from_slice(header.value);
                        head.extend_from_slice(consts::LINE_END.as_bytes());
                    }
                }
                head.extend_from_slice(if websocket {
                    consts::UPGRADE_END
                } else {
                    consts::CLOSE_END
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
                    return reply(handle, status, consts::EMPTY_REPLY).await;
                }
                let chunks = handle.byte_chunks();
                futures::pin_mut!(chunks);
                while let Some(chunk) = chunks.try_next().await? {
                    if chunked {
                        let mut bytes =
                            format!("{:x}{}", chunk.len(), consts::LINE_END)
                                .into_bytes();
                        bytes.extend_from_slice(&chunk);
                        bytes.extend_from_slice(consts::LINE_END.as_bytes());
                        wire::send_bytes(fd, &bytes).await?;
                    } else {
                        wire::send_bytes(fd, &chunk).await?;
                    }
                }
                if chunked {
                    wire::send_bytes(fd, consts::CHUNK_END).await?;
                }
                if !websocket {
                    wire::send_bytes(fd, &[]).await?;
                }
                // 교시: "REST API 및 WS 중계."
                // WebSocket input and backend completion advance together.
                // Each receive keeps its buffer until its eDMA completion.
                if websocket {
                    let upload = async {
                        loop {
                            let mut bytes = Vec::new();
                            let count = builtins::socket::recv(
                                handle.as_raw_fd(),
                                &mut bytes,
                                consts::CHUNK_BYTES as u64,
                                true,
                            )
                            .await?;
                            wire::send_bytes(fd, &bytes).await?;
                            if count == 0 {
                                return Ok::<_, wasm_direct_core::error::Error>(
                                    (),
                                );
                            }
                        }
                    };
                    let completed = wire::recv::<bool>(fd);
                    let (uploaded, completed) =
                        futures::join!(upload, completed);
                    return uploaded.and(completed.map(|_| ()));
                }
                // 교시: "REST API 및 WS 중계."
                // Request-body completion retains the browser's disconnect
                // with its response. Both eDMA receives finish before the
                // gateway descriptor and their buffers leave this owner.
                let completed = Cell::new(false);
                let response = async {
                    let answer = wire::recv::<bool>(fd).await;
                    completed.set(true);
                    answer.map(|_| ())
                };
                let disconnected = async {
                    while !completed.get() {
                        let mut bytes = Vec::<u8>::new();
                        let received = builtins::socket::recv(
                            handle.as_raw_fd(),
                            &mut bytes,
                            consts::REQUEST_CLOSE_BYTES,
                            true,
                        )
                        .await;
                        if completed.get() {
                            break;
                        }
                        match received {
                            Ok(0) => return wire::cancel(fd).await,
                            Ok(_) => {}
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    ErrorKind::WouldBlock
                                        | ErrorKind::Interrupted
                                ) => {}
                            Err(error) => {
                                let _ = wire::cancel(fd).await;
                                return Err(error);
                            }
                        }
                        builtins::time::sleep(Duration::from_millis(
                            consts::REQUEST_CLOSE_MILLISECONDS,
                        ))
                        .await?;
                    }
                    Ok(())
                };
                let (response, disconnected) =
                    futures::join!(response, disconnected);
                response.and(disconnected)
            }
        }
    }
    .await;
    let closed = socket.close().await;
    result.and(closed)
}
