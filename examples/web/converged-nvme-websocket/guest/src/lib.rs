//! Serves CNV1 block requests over a WebSocket inside a Wasm guest.

#![cfg_attr(not(feature = "std"), no_std)]
#![feature(type_alias_impl_trait)]

extern crate alloc;

use alloc::{format, vec, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD};
use sha1::{Digest, Sha1};
use wasm_direct_core::{
    builtins::socket,
    error::{ErrorKind, bail},
    primitive::{Primitive, U64Primitive},
    result::Result,
};

use self::protocol::*;

mod consts;
pub mod protocol;

// Unlike recv_buf_exact in the existing scenario, these loops tolerate TCP
// short reads and writes. A slice remains borrowed until each eDMA await ends.
/// Fills `dst` from socket `fd`, tolerating short reads.
async fn receive(fd: i32, mut dst: &mut [u8]) -> Result<()> {
    while !dst.is_empty() {
        let n = unsafe {
            socket::recv_raw(
                fd,
                dst.as_mut_ptr().cast(),
                dst.len().to_u64(),
                false,
            )
            .await?
        }
        .to_usize_or_max();
        if n == 0 {
            bail!(UnexpectedEof, "peer closed while receiving");
        }
        if n > dst.len() {
            bail!(InvalidData, "eDMA receive exceeded slice");
        }
        dst = &mut dst[n..];
    }
    Ok(())
}
/// Writes all of `src` to socket `fd`, tolerating short writes.
async fn send(fd: i32, mut src: &[u8]) -> Result<()> {
    while !src.is_empty() {
        let n = socket::send(src, fd, src.len().to_u64(), false)
            .await?
            .to_usize_or_max();
        if n == 0 || n > src.len() {
            bail!(WriteZero, "eDMA send made invalid progress");
        }
        src = &src[n..];
    }
    Ok(())
}

/// Answers the WebSocket upgrade request on `fd`.
async fn upgrade(fd: i32) -> Result<()> {
    // Read only through CRLFCRLF so a pipelined first frame is never discarded.
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == 8192 {
            bail!(InvalidInput, "HTTP header exceeds 8KiB");
        }
        let mut b = [0];
        receive(fd, &mut b).await?;
        bytes.push(b[0]);
    }
    let text = core::str::from_utf8(&bytes)?;
    let mut lines = text.split("\r\n");
    let mut valid = lines.next() == Some("GET /nvme HTTP/1.1");
    let (
        mut host,
        mut connection,
        mut upgrade,
        mut version,
        mut protocol,
        mut key,
    ) = (false, false, false, false, false, None);
    for line in lines.filter(|s| !s.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            valid = false;
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            host = !value.is_empty();
        }
        if name.eq_ignore_ascii_case("upgrade") {
            upgrade = value.eq_ignore_ascii_case("websocket");
        }
        if name.eq_ignore_ascii_case("connection") {
            connection = value
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("upgrade"));
        }
        if name.eq_ignore_ascii_case("sec-websocket-version") {
            version = value == "13";
        }
        if name.eq_ignore_ascii_case("sec-websocket-protocol") {
            protocol =
                value.split(',').any(|v| v.trim() == "converged-nvme-v1");
        }
        if name.eq_ignore_ascii_case("sec-websocket-key") {
            if key.is_some() {
                valid = false;
            }
            key = Some(value);
        }
    }
    let key = key.unwrap_or_default();
    valid &= STANDARD.decode(key).is_ok_and(|b| b.len() == 16);
    if !(valid && host && connection && upgrade && version && protocol) {
        send(fd, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
        bail!(InvalidInput, "invalid WebSocket upgrade");
    }
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = STANDARD.encode(sha.finalize());
    send(fd, format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: converged-nvme-v1\r\n\r\n").as_bytes()).await
}

/// Writes one unmasked WebSocket frame of opcode `op`.
async fn frame(fd: i32, op: u8, data: &[u8]) -> Result<()> {
    let mut header = vec![0x80 | op];
    let length = data.len();
    if let Ok(n) = u8::try_from(length)
        && n < 126
    {
        header.push(n);
    } else if let Ok(n) = u16::try_from(length) {
        header.push(126);
        header.extend_from_slice(&n.to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&length.to_u64().to_be_bytes());
    }
    send(fd, &header).await?;
    send(fd, data).await
}
/// Sends a close frame with `code` and answers it.
async fn close(fd: i32, code: u16) -> Result<u32> {
    frame(fd, 8, &code.to_be_bytes()).await?;
    Ok(u32::from(code))
}
/// Records the stage one request of connection `conn` reaches.
fn trace(conn: u32, id: u32, stage: &str) {
    ::wasm_direct_core::tracing::info!(
        actor = "wasm",
        connection = conn,
        id,
        stage,
        "CNV1 stage"
    );
}

/// Borrowed host descriptors: the runner owns them through completion/trap.
/// The backend sends the geometry ahead of the first request.
#[wasm_direct_core::export(namespace = "converged", name = "serve")]
pub async fn serve(fd: i32, backend: i32, conn: u32) -> Result<u32> {
    let mut geometry = [0; 24];
    receive(backend, &mut geometry).await?;
    let capacity = u64::from_le_bytes(geometry[0..8].try_into().unwrap());
    let block_size = u32::from_le_bytes(geometry[8..12].try_into().unwrap());
    let nsid = u32::from_le_bytes(geometry[12..16].try_into().unwrap());
    let readonly = geometry[16] != 0;
    upgrade(fd).await?;
    let mut fragments: Option<Vec<u8>> = None;
    let mut last_id = 0;
    loop {
        let mut h = vec![0; 2];
        receive(fd, &mut h).await?;
        let parsed = loop {
            match frame_header(&h) {
                Err(code) => return close(fd, code).await,
                Ok(Some(parsed)) => break parsed,
                Ok(None) => {
                    let mut byte = [0];
                    receive(fd, &mut byte).await?;
                    h.push(byte[0]);
                }
            }
        };
        let (fin, op, len, header_len) = parsed;
        let mask = &h[header_len - 4..header_len];
        let mut data = vec![0; len];
        receive(fd, &mut data).await?;
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
        match op {
            8 => {
                if data.len() == 1 {
                    return close(fd, 1002).await;
                }
                if data.len() >= 2 {
                    let code = u16::from_be_bytes([data[0], data[1]]);
                    if !((1000..=1014).contains(&code)
                        && ![1004, 1005, 1006].contains(&code)
                        || (3000..=4999).contains(&code))
                    {
                        return close(fd, 1002).await;
                    }
                    if core::str::from_utf8(&data[2..]).is_err() {
                        return close(fd, 1007).await;
                    }
                }
                frame(fd, 8, &data).await?;
                return Ok(0);
            }
            9 => {
                frame(fd, 10, &data).await?;
                continue;
            }
            10 => continue,
            1 => return close(fd, 1003).await,
            2 if fragments.is_some() => return close(fd, 1002).await,
            2 if !fin => {
                fragments = Some(data);
                continue;
            }
            0 => {
                let Some(mut current) = fragments.take() else {
                    return close(fd, 1002).await;
                };
                if current.len() + data.len() > MAX_MESSAGE {
                    return close(fd, 1009).await;
                }
                current.extend_from_slice(&data);
                if !fin {
                    fragments = Some(current);
                    continue;
                }
                data = current;
            }
            _ => {}
        }
        let request = match Request::decode(&data) {
            Ok(r) => r,
            Err(_) => return close(fd, 1002).await,
        };
        trace(conn, request.id, "websocket-receive");
        let status = if request.id <= last_id {
            Err(BAD_ID)
        } else {
            last_id = request.id;
            request.admit(data.len(), capacity, block_size, nsid, readonly)
        };
        let response = match status {
            Err(status) => {
                trace(conn, request.id, "wasm-reject");
                request.response(status, &[])
            }
            Ok(expected) => {
                trace(conn, request.id, "wasm-admit");
                trace(conn, request.id, "edma-submit");
                let length = u32::try_from(data.len())
                    .map_err(|_| ErrorKind::InvalidData)?;
                send(backend, &length.to_le_bytes()).await?;
                send(backend, &data).await?;
                let mut size = [0; 4];
                receive(backend, &mut size).await?;
                let size = u32::from_le_bytes(size).to_usize_or_max();
                if !(HEADER..=MAX_MESSAGE).contains(&size) {
                    bail!(InvalidData, "invalid backend completion length");
                }
                let mut response = vec![0; size];
                receive(backend, &mut response).await?;
                let status = response[5];
                let payload = if status == OK && request.op == READ {
                    expected
                } else {
                    0
                };
                // Never forward an unrelated or inconsistent completion.
                let canonical = request.response(status, &response[HEADER..]);
                if status > BAD_ID
                    || response != canonical
                    || size != HEADER + payload
                {
                    bail!(
                        InvalidData,
                        "backend completion correlation mismatch"
                    );
                }
                trace(conn, request.id, "edma-complete");
                response
            }
        };
        frame(fd, 2, &response).await?;
        trace(conn, request.id, "websocket-send");
    }
}
