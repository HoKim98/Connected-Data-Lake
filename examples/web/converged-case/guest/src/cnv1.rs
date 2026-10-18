//! Receives complete CNV1 log ranges directly into their final guest slices.

use wasm_direct_core::{
    builtins::{clock, socket},
    error::{ErrorKind, bail},
    primitive::U64Primitive,
    result::Result,
};

/// Fills one guest slice while retaining its allocation through completion.
async fn receive(fd: i32, mut bytes: &mut [u8]) -> Result<()> {
    while !bytes.is_empty() {
        let received = unsafe {
            socket::recv_raw(
                fd,
                bytes.as_mut_ptr().cast(),
                bytes.len().to_u64(),
                false,
            )
            .await?
        };
        let received =
            usize::try_from(received).map_err(|_| ErrorKind::InvalidData)?;
        if received == 0 || received > bytes.len() {
            bail!(UnexpectedEof, "CNV1 input ended before its declared length");
        }
        bytes = &mut bytes[received..];
    }
    Ok(())
}

/// Sends one guest slice through the existing asynchronous socket interface.
pub(crate) async fn send(fd: i32, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let completed =
            socket::send(bytes, fd, bytes.len().to_u64(), false).await?;
        let completed =
            usize::try_from(completed).map_err(|_| ErrorKind::InvalidData)?;
        if completed == 0 || completed > bytes.len() {
            bail!(WriteZero, "socket output made incomplete progress");
        }
        bytes = &bytes[completed..];
    }
    Ok(())
}

/// Sends a masked request or control frame with a fresh random masking key.
async fn client_frame(fd: i32, opcode: u8, bytes: &[u8]) -> Result<()> {
    if bytes.len() > 125 {
        bail!(InvalidInput, "client metadata frame exceeds 125 bytes");
    }
    let mut frame = [0; 131];
    frame[0] = 0x80 | opcode;
    frame[1] = 0x80 | bytes.len() as u8;
    clock::fill_random(&mut frame[2..6]).await?;
    for (index, byte) in bytes.iter().enumerate() {
        frame[6 + index] = byte ^ frame[2 + index % 4];
    }
    send(fd, &frame[..6 + bytes.len()]).await
}

/// Receives a CNV1 message, placing every data byte in its final log slice.
async fn completion(
    fd: i32,
    expected: &[u8; 32],
    payload: &mut [u8],
) -> Result<()> {
    let mut header = [0; 32];
    let mut position = 0usize;
    let mut started = false;
    let total = header.len() + payload.len();
    loop {
        let mut frame = [0; 2];
        receive(fd, &mut frame).await?;
        let fin = frame[0] & 0x80 != 0;
        let opcode = frame[0] & 15;
        let small = frame[1] & 127;
        if frame[0] & 0x70 != 0 || frame[1] & 0x80 != 0 {
            bail!(InvalidData, "CNV1 server frame flags are invalid");
        }
        let length = match small {
            126 => {
                let mut extended = [0; 2];
                receive(fd, &mut extended).await?;
                let value = u16::from_be_bytes(extended);
                if value < 126 {
                    bail!(InvalidData, "WebSocket length uses excess bytes");
                }
                u64::from(value)
            }
            127 => {
                let mut extended = [0; 8];
                receive(fd, &mut extended).await?;
                let value = u64::from_be_bytes(extended);
                if value < 65536 || value >> 63 != 0 {
                    bail!(InvalidData, "WebSocket length exceeds its encoding");
                }
                value
            }
            value => u64::from(value),
        };
        if opcode >= 8 {
            if !fin || small > 125 || ![8, 9, 10].contains(&opcode) {
                bail!(InvalidData, "WebSocket control frame is invalid");
            }
            let mut control = [0; 125];
            let control = &mut control[..length as usize];
            receive(fd, control).await?;
            match opcode {
                9 => client_frame(fd, 10, control).await?,
                8 => {
                    if control.len() == 1 {
                        bail!(InvalidData, "WebSocket close code is truncated");
                    }
                    if control.len() >= 2 {
                        let code = u16::from_be_bytes([control[0], control[1]]);
                        if !((1000..=1014).contains(&code)
                            && ![1004, 1005, 1006].contains(&code)
                            || (3000..=4999).contains(&code))
                            || core::str::from_utf8(&control[2..]).is_err()
                        {
                            bail!(
                                InvalidData,
                                "WebSocket close body is invalid"
                            );
                        }
                    }
                    client_frame(fd, 8, control).await?;
                    bail!(
                        UnexpectedEof,
                        "namespace closed before log completion"
                    );
                }
                _ => {}
            }
            continue;
        }
        if (!started && opcode != 2) || (started && opcode != 0) {
            bail!(InvalidData, "CNV1 completion requires binary continuation");
        }
        started = true;
        let mut remaining =
            usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?;
        if remaining > total - position {
            bail!(InvalidData, "CNV1 completion exceeds the requested range");
        }
        if position < header.len() {
            let count = remaining.min(header.len() - position);
            receive(fd, &mut header[position..position + count]).await?;
            position += count;
            remaining -= count;
            if position == header.len() && header != *expected {
                bail!(InvalidData, "CNV1 completion fields differ from READ");
            }
        }
        if remaining > 0 {
            let offset = position - header.len();
            receive(fd, &mut payload[offset..offset + remaining]).await?;
            position += remaining;
        }
        if fin {
            if position != total {
                bail!(UnexpectedEof, "CNV1 completion carries a short payload");
            }
            return Ok(());
        }
    }
}

/// Reads the allowed namespace blocks directly into a fixed guest allocation.
pub(crate) async fn read(
    fd: i32,
    nsid: u32,
    lba: u64,
    first_id: u32,
    input: &mut [u8],
) -> Result<u32> {
    let mut last_id = 0;
    for (index, chunk) in input.chunks_mut(65536).enumerate() {
        let id = first_id
            .checked_add(
                u32::try_from(index).map_err(|_| ErrorKind::InvalidInput)?,
            )
            .ok_or(ErrorKind::InvalidInput)?;
        let offset = lba
            .checked_add(index.to_u64() * 16)
            .ok_or(ErrorKind::InvalidInput)?;
        let mut request = [0; 32];
        request[..4].copy_from_slice(b"CNV1");
        request[4] = 2;
        request[8..12].copy_from_slice(&id.to_le_bytes());
        request[12..16].copy_from_slice(&nsid.to_le_bytes());
        request[16..24].copy_from_slice(&offset.to_le_bytes());
        request[24..28]
            .copy_from_slice(&((chunk.len() / 4096) as u32).to_le_bytes());
        client_frame(fd, 2, &request).await?;
        request[28..32].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
        completion(fd, &request, chunk).await?;
        last_id = id;
    }
    Ok(last_id)
}
