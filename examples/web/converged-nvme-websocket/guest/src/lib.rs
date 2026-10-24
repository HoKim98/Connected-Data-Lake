//! Serves CNV1 block requests over a WebSocket inside a Wasm guest.

#![cfg_attr(not(feature = "std"), no_std)]
#![feature(type_alias_impl_trait)]

extern crate alloc;

use alloc::{format, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD};
use sha1::{Digest, Sha1};
use wasm_direct_core::{
    builtins::socket,
    error::{ErrorKind, bail},
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};

use self::{consts::WEBSOCKET_GUID, protocol::*};

mod consts;
mod direct;
mod pipeline;
pub mod protocol;

/// Fills `dst` from socket `fd` across short reads; the slice stays borrowed
/// through each await.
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
            bail!(InvalidData, "socket receive exceeded the slice");
        }
        dst = &mut dst[n..];
    }
    Ok(())
}

/// Writes all of `src` to socket `fd` across short writes; the slice stays
/// borrowed through each await.
async fn send(fd: i32, mut src: &[u8]) -> Result<()> {
    while !src.is_empty() {
        let n = socket::send(src, fd, src.len().to_u64(), false)
            .await?
            .to_usize_or_max();
        if n == 0 || n > src.len() {
            bail!(WriteZero, "socket send made invalid progress");
        }
        src = &src[n..];
    }
    Ok(())
}

/// Answers the WebSocket upgrade request on `fd`.
async fn upgrade(fd: i32, maximum_depth: u32) -> Result<u32> {
    // Read through CRLFCRLF alone so a pipelined first frame stays in the
    // socket.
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
    let mut requested_depth = None;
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
        if name.eq_ignore_ascii_case("x-cnv1-request-depth") {
            if requested_depth.is_some() {
                valid = false;
            }
            match value.parse::<u32>() {
                Ok(depth) if depth > 0 => requested_depth = Some(depth),
                _ => valid = false,
            }
        }
    }
    let key = key.unwrap_or_default();
    valid &= STANDARD.decode(key).is_ok_and(|b| b.len() == 16);
    if !(valid && host && connection && upgrade && version && protocol) {
        send(fd, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
        bail!(InvalidInput, "invalid WebSocket upgrade");
    }
    let accept = STANDARD.encode(
        Sha1::new()
            .chain_update(key.as_bytes())
            .chain_update(WEBSOCKET_GUID)
            .finalize(),
    );
    let depth = requested_depth.unwrap_or(maximum_depth).min(maximum_depth);
    send(fd, format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: converged-nvme-v1\r\nX-CNV1-Request-Depth: {depth}\r\n\r\n").as_bytes()).await?;
    Ok(depth)
}

/// Writes one unmasked WebSocket frame of opcode `op`.
async fn frame(fd: i32, op: u8, data: &[u8]) -> Result<()> {
    let mut header = [0; 10];
    header[0] = 0x80 | op;
    let length = data.len();
    let used = if let Ok(n) = u8::try_from(length)
        && n < 126
    {
        header[1] = n;
        2
    } else if let Ok(n) = u16::try_from(length) {
        header[1] = 126;
        header[2..4].copy_from_slice(&n.to_be_bytes());
        4
    } else {
        header[1] = 127;
        header[2..10].copy_from_slice(&length.to_u64().to_be_bytes());
        10
    };
    send(fd, &header[..used]).await?;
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
        actor = "guest",
        connection = conn,
        id,
        stage,
        "CNV1 stage"
    );
}

/// Applies the frame mask in the same packet region supplied to eDMA.
fn unmask(data: &mut [u8], mask: [u8; 4]) {
    let tail = cfg_select! {
        all(target_arch = "wasm32", target_feature = "simd128") => {
            {
                use core::arch::wasm32::{
                    i32x4_splat, v128, v128_load, v128_store, v128_xor,
                };
                let vector = i32x4_splat(i32::from_le_bytes(mask));
                let mut chunks = data.chunks_exact_mut(16);
                for chunk in &mut chunks {
                    // SAFETY: Each chunk holds sixteen readable and writable
                    // bytes. The vector operations accept unaligned pointers.
                    unsafe {
                        let value = v128_load(chunk.as_ptr().cast::<v128>());
                        v128_store(
                            chunk.as_mut_ptr().cast::<v128>(),
                            v128_xor(value, vector),
                        );
                    }
                }
                chunks.into_remainder()
            }
        }
        _ => &mut *data,
    };
    let mask_word = u64::from_le_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let (chunks, remainder) = tail.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_le_bytes(*chunk) ^ mask_word).to_le_bytes();
    }
    for (i, b) in remainder.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
}

async fn receive_masked(
    fd: i32,
    data: &mut [u8],
    mask: [u8; 4],
    incremental: bool,
    receive_span_bytes: usize,
) -> Result<()> {
    if !incremental {
        receive(fd, data).await?;
        unmask(data, mask);
        return Ok(());
    }
    let mut filled = 0;
    while filled < data.len() {
        // The default io-uring force_nonblock=false setting returns the first
        // positive Recv completion while retaining asynchronous submission.
        let count = unsafe {
            socket::recv_raw(
                fd,
                data[filled..].as_mut_ptr().cast(),
                (data.len() - filled).min(receive_span_bytes).to_u64(),
                true,
            )
            .await?
        }
        .to_usize_or_max();
        if count == 0 {
            bail!(UnexpectedEof, "peer closed while receiving");
        }
        if count > data.len() - filled {
            bail!(InvalidData, "socket receive exceeded the slice");
        }
        let phase = filled % 4;
        let rotated = core::array::from_fn(|index| mask[(phase + index) % 4]);
        unmask(&mut data[filled..filled + count], rotated);
        filled += count;
    }
    Ok(())
}

enum Incoming {
    Request(Request, usize, Option<[u8; 4]>),
    Control {
        opcode: u8,
        length: usize,
        closing: bool,
    },
    Close(u16),
    Ignore,
}

#[derive(Default)]
struct FrameReader {
    fragments: Option<Vec<u8>>,
    incremental_mask: bool,
    receive_span_bytes: usize,
    write_stream_bytes: usize,
}

impl FrameReader {
    fn new(
        incremental_mask: bool,
        receive_span_bytes: usize,
        write_stream_bytes: usize,
    ) -> Self {
        Self {
            incremental_mask,
            receive_span_bytes,
            write_stream_bytes,
            ..Self::default()
        }
    }

    async fn read(
        &mut self,
        fd: i32,
        packet: &mut direct::Packet,
    ) -> Result<Incoming> {
        loop {
            let mut h = [0; 14];
            receive(fd, &mut h[..2]).await?;
            if let Err(code) = frame_header(&h[..2]) {
                return Ok(Incoming::Close(code));
            }
            if h[0] == 0x82
                && h[1] == 0x80 | u8::from_usize_or_max(HEADER)
                && self.fragments.is_none()
            {
                let header = packet.request_header_mut();
                header[..2].copy_from_slice(&h[..2]);
                receive(fd, &mut header[2..]).await?;
                let mask = header[2..6].try_into().unwrap();
                unmask(&mut header[6..], mask);
                let request = match Request::decode(&header[6..]) {
                    Ok(request) => request,
                    Err(_) => return Ok(Incoming::Close(1002)),
                };
                return Ok(Incoming::Request(request, HEADER, None));
            }
            let extended = match h[1] & 127 {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            let used = 2 + extended + 4;
            receive(fd, &mut h[2..used]).await?;
            let parsed = match frame_header(&h[..used]) {
                Err(code) => return Ok(Incoming::Close(code)),
                Ok(Some(parsed)) => parsed,
                Ok(None) => return Ok(Incoming::Close(1002)),
            };
            let (fin, op, len, header_len) = parsed;
            let mask: [u8; 4] =
                h[header_len - 4..header_len].try_into().unwrap();
            let data = packet.message_mut(len);
            let mut body_begin = 0;
            if self.write_stream_bytes > 0
                && fin
                && op == 2
                && self.fragments.is_none()
                && len > HEADER + self.write_stream_bytes
            {
                receive_masked(
                    fd,
                    &mut data[..HEADER],
                    mask,
                    self.incremental_mask,
                    self.receive_span_bytes,
                )
                .await?;
                let request = match Request::decode(&data[..HEADER]) {
                    Ok(request) => request,
                    Err(_) => return Ok(Incoming::Close(1002)),
                };
                if request.op == WRITE {
                    return Ok(Incoming::Request(request, len, Some(mask)));
                }
                body_begin = HEADER;
            }
            receive_masked(
                fd,
                &mut data[body_begin..],
                mask,
                self.incremental_mask,
                self.receive_span_bytes,
            )
            .await?;
            let mut message_length = len;
            match op {
                8 => {
                    if data.len() == 1 {
                        return Ok(Incoming::Close(1002));
                    }
                    if data.len() >= 2 {
                        let code = u16::from_be_bytes([data[0], data[1]]);
                        if !((1000..=1014).contains(&code)
                            && ![1004, 1005, 1006].contains(&code)
                            || (3000..=4999).contains(&code))
                        {
                            return Ok(Incoming::Close(1002));
                        }
                        if core::str::from_utf8(&data[2..]).is_err() {
                            return Ok(Incoming::Close(1007));
                        }
                    }
                    return Ok(Incoming::Control {
                        opcode: 8,
                        length: len,
                        closing: true,
                    });
                }
                9 => {
                    return Ok(Incoming::Control {
                        opcode: 10,
                        length: len,
                        closing: false,
                    });
                }
                10 => return Ok(Incoming::Ignore),
                1 => return Ok(Incoming::Close(1003)),
                2 if self.fragments.is_some() => {
                    return Ok(Incoming::Close(1002));
                }
                2 if !fin => {
                    self.fragments = Some(data.to_vec());
                    continue;
                }
                0 => {
                    let Some(mut current) = self.fragments.take() else {
                        return Ok(Incoming::Close(1002));
                    };
                    if current.len() + data.len() > MAX_MESSAGE {
                        return Ok(Incoming::Close(1009));
                    }
                    current.extend_from_slice(data);
                    if !fin {
                        self.fragments = Some(current);
                        continue;
                    }
                    message_length = current.len();
                    packet
                        .message_mut(message_length)
                        .copy_from_slice(&current);
                }
                _ => {}
            }
            let data = packet.message(message_length);
            let request = match Request::decode(data) {
                Ok(r) => r,
                Err(_) => return Ok(Incoming::Close(1002)),
            };
            return Ok(Incoming::Request(request, message_length, None));
        }
    }
}

/// Serves the WebSocket connection on `fd` using the namespace geometry on
/// `backend`. Direct mode awaits block I/O through guest eDMA; file mode uses
/// the existing bridge. The host retains every descriptor throughout the call.
#[wasm_direct_core::export(namespace = "converged", name = "serve")]
pub async fn serve(fd: i32, backend: i32, conn: u32) -> Result<u32> {
    serve_inner(fd, backend, conn, 0, 0).await
}

/// Uses a guest-owned packet arena whose mapping encloses this call.
#[wasm_direct_core::export(namespace = "converged", name = "serve_arena")]
pub async fn serve_arena(
    fd: i32,
    backend: i32,
    conn: u32,
    arena: u32,
    arena_length: u32,
) -> Result<u32> {
    serve_inner(fd, backend, conn, arena, arena_length).await
}

async fn serve_inner(
    fd: i32,
    backend: i32,
    conn: u32,
    arena: u32,
    arena_length: u32,
) -> Result<u32> {
    let mut geometry = [0; 44];
    receive(backend, &mut geometry).await?;
    let capacity = u64::from_le_bytes(geometry[0..8].try_into().unwrap());
    let block_size = u32::from_le_bytes(geometry[8..12].try_into().unwrap());
    let nsid = u32::from_le_bytes(geometry[12..16].try_into().unwrap());
    let readonly = geometry[16] != 0;
    let receive_span_bytes =
        u32::from_le_bytes(geometry[24..28].try_into().unwrap()).to_usize();
    let ready_replies = geometry[19] & 2 != 0;
    let reuse_write_packet = geometry[19] & 4 != 0;
    let read_stream_bytes =
        u32::from_le_bytes(geometry[28..32].try_into().unwrap()).to_usize();
    let read_stream_ranges =
        u32::from_le_bytes(geometry[32..36].try_into().unwrap()).to_usize();
    let write_stream_bytes =
        u32::from_le_bytes(geometry[36..40].try_into().unwrap()).to_usize();
    let write_stream_ranges =
        u32::from_le_bytes(geometry[40..44].try_into().unwrap()).to_usize();
    let reader = FrameReader::new(
        geometry[19] & 1 != 0,
        receive_span_bytes,
        if geometry[17] == 1 {
            write_stream_bytes
        } else {
            0
        },
    );
    if !(2..=16).contains(&read_stream_ranges) {
        bail!(InvalidData, "READ streaming requires two to sixteen ranges");
    }
    if read_stream_bytes > MAX_DATA
        || !read_stream_bytes.is_multiple_of(IO_ALIGNMENT)
    {
        bail!(InvalidData, "READ streaming requires aligned guest spans");
    }
    if !(2..=16).contains(&write_stream_ranges)
        || write_stream_bytes > MAX_DATA
        || !write_stream_bytes.is_multiple_of(IO_ALIGNMENT)
    {
        bail!(
            InvalidData,
            "WRITE streaming requires aligned bounded spans"
        );
    }
    let request_depth =
        u32::from_le_bytes(geometry[20..24].try_into().unwrap()).max(1);
    if request_depth > 32 {
        bail!(InvalidData, "request depth exceeds thirty-two packets");
    }
    let direct = if geometry[17] == 1 {
        if usize::from(geometry[18]) != DIRECT_DEVICE_COUNT
            || block_size != u32::from_usize_or_max(IO_ALIGNMENT)
        {
            bail!(InvalidData, "direct mode requires eight aligned namespaces");
        }
        let mut bytes = [0; DIRECT_GEOMETRY];
        receive(backend, &mut bytes).await?;
        Some(direct::Direct::new(&bytes, capacity)?)
    } else {
        None
    };
    let request_depth = upgrade(fd, request_depth).await?;
    let mut packets = unsafe {
        direct::Packet::pool(request_depth.to_usize(), arena, arena_length)?
    };
    if let Some(direct) = &direct
        && (request_depth > 1
            || read_stream_bytes > 0
            || write_stream_bytes > 0)
    {
        return pipeline::serve(
            fd,
            conn,
            direct,
            packets,
            reader,
            pipeline::Settings {
                capacity,
                block_size,
                nsid,
                readonly,
                ready_replies,
                reuse_write_packet,
                streams: pipeline::Streams {
                    read_bytes: read_stream_bytes,
                    read_ranges: read_stream_ranges,
                    write_bytes: write_stream_bytes,
                    write_ranges: write_stream_ranges,
                },
            },
        )
        .await;
    }
    let mut packet = packets.pop().unwrap();
    let mut reader = reader;
    let mut last_id = 0;
    loop {
        let (request, message_length) =
            match reader.read(fd, &mut packet).await? {
                Incoming::Request(request, length, mask) => {
                    if let Some(mask) = mask {
                        receive_masked(
                            fd,
                            packet.payload_mut(length - HEADER),
                            mask,
                            true,
                            receive_span_bytes,
                        )
                        .await?;
                    }
                    (request, length)
                }
                Incoming::Control {
                    opcode,
                    length,
                    closing,
                } => {
                    frame(fd, opcode, packet.message(length)).await?;
                    if closing {
                        return Ok(0);
                    }
                    continue;
                }
                Incoming::Close(code) => return close(fd, code).await,
                Incoming::Ignore => continue,
            };
        let data = packet.message(message_length);
        trace(conn, request.id, "websocket-receive");
        let status = if request.id <= last_id {
            Err(BAD_ID)
        } else {
            last_id = request.id;
            request.admit(message_length, capacity, block_size, nsid, readonly)
        };
        let response_length = match status {
            Err(status) => {
                trace(conn, request.id, "guest-reject");
                packet.completion(request, status, 0);
                HEADER
            }
            Ok(count) if direct.is_some() => {
                trace(conn, request.id, "guest-admit");
                trace(conn, request.id, "guest-device-submit");
                let (status, length) = match direct
                    .as_ref()
                    .unwrap()
                    .execute(request, count, &mut packet)
                    .await
                {
                    Ok(length) => (OK, length),
                    Err(error) => {
                        ::wasm_direct_core::tracing::warn!(
                            connection = conn, id = request.id, %error,
                            "direct guest request failed"
                        );
                        (IO_ERROR, 0)
                    }
                };
                trace(conn, request.id, "guest-device-complete");
                packet.completion(request, status, length);
                HEADER + length
            }
            Ok(_) => {
                trace(conn, request.id, "guest-admit");
                trace(conn, request.id, "bridge-send");
                let length = u32::try_from(data.len())
                    .map_err(|_| ErrorKind::InvalidData)?;
                send(backend, &length.to_le_bytes()).await?;
                send(backend, data).await?;
                let mut size = [0; 4];
                receive(backend, &mut size).await?;
                let size = u32::from_le_bytes(size).to_usize_or_max();
                if !(HEADER..=MAX_MESSAGE).contains(&size) {
                    bail!(InvalidData, "invalid backend completion length");
                }
                receive(backend, packet.message_mut(size)).await?;
                trace(conn, request.id, "bridge-receive");
                size
            }
        };
        send(fd, packet.response_frame(response_length)).await?;
        trace(conn, request.id, "websocket-send");
    }
}
