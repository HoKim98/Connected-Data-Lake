//! Decodes selected PNG images into model inputs inside a WebAssembly guest.

#![feature(type_alias_impl_trait)]

use std::io::Cursor;

use wasm_direct_core::{
    builtins::{clock, socket},
    error::{ErrorKind, bail},
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};

mod memory;

/// One decoded eight-bit image.
struct Pixels {
    width: usize,
    height: usize,
    channels: usize,
    bytes: Vec<u8>,
}

/// Decodes PNG palette, grayscale, RGB, and alpha-bearing inputs.
fn decode(input: &[u8]) -> Result<Pixels> {
    let mut decoder = png::Decoder::new(Cursor::new(input));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().map_err(|_| ErrorKind::InvalidData)?;
    let length = reader.output_buffer_size().ok_or(ErrorKind::InvalidData)?;
    let mut bytes = vec![0; length];
    let info = reader
        .next_frame(&mut bytes)
        .map_err(|_| ErrorKind::InvalidData)?;
    let channels = match info.color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => return Err(ErrorKind::InvalidData.into()),
    };
    bytes.truncate(info.buffer_size());
    Ok(Pixels {
        width: usize::try_from(info.width)
            .map_err(|_| ErrorKind::InvalidData)?,
        height: usize::try_from(info.height)
            .map_err(|_| ErrorKind::InvalidData)?,
        channels,
        bytes,
    })
}

impl Pixels {
    /// Returns one RGB component, expanding grayscale to three channels.
    fn component(&self, x: usize, y: usize, channel: usize) -> f32 {
        let channel = if self.channels <= 2 { 0 } else { channel };
        f32::from(self.bytes[(y * self.width + x) * self.channels + channel])
    }
}

/// Maps an output pixel center into a clamped source coordinate.
fn coordinate(
    index: usize,
    source: usize,
    target: usize,
) -> (usize, usize, f32) {
    let value = ((index.to_f32_rounded() + 0.5) * source.to_f32_rounded()
        / target.to_f32_rounded()
        - 0.5)
        .clamp(0.0, (source - 1).to_f32_rounded());
    // SAFETY: `value` is finite and lies in `[0, source - 1]`, so its floor
    // fits `usize`.
    let lower = unsafe { value.floor().to_int_unchecked::<usize>() };
    (
        lower,
        (lower + 1).min(source - 1),
        value - lower.to_f32_rounded(),
    )
}

/// Produces RGB preview bytes followed by normalized CHW float32 values.
fn image(pixels: &Pixels, width: usize, height: usize, output: &mut Vec<u8>) {
    let count = width * height;
    let mut tensor = vec![0.0f32; count * 3];
    for y in 0..height {
        let (y0, y1, fy) = coordinate(y, pixels.height, height);
        for x in 0..width {
            let (x0, x1, fx) = coordinate(x, pixels.width, width);
            for channel in 0..3 {
                let upper = pixels.component(x0, y0, channel) * (1.0 - fx)
                    + pixels.component(x1, y0, channel) * fx;
                let lower = pixels.component(x0, y1, channel) * (1.0 - fx)
                    + pixels.component(x1, y1, channel) * fx;
                let value = (upper * (1.0 - fy) + lower * fy).clamp(0.0, 255.0);
                // SAFETY: `value` is finite and lies in `[0, 255]`, so its
                // rounding fits `u8`.
                output.push(unsafe { value.round().to_int_unchecked::<u8>() });
                tensor[channel * count + y * width + x] = value / 255.0;
            }
        }
    }
    for value in tensor {
        output.extend_from_slice(&value.to_le_bytes());
    }
}

/// Resizes annotation masks with nearest-neighbor sampling and emits 0/1.
fn mask(pixels: &Pixels, width: usize, height: usize, output: &mut Vec<u8>) {
    for y in 0..height {
        let source_y =
            ((2 * y + 1) * pixels.height / (2 * height)).min(pixels.height - 1);
        for x in 0..width {
            let source_x = ((2 * x + 1) * pixels.width / (2 * width))
                .min(pixels.width - 1);
            output
                .push(u8::from(pixels.component(source_x, source_y, 0) > 0.0));
        }
    }
}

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
async fn send(fd: i32, mut bytes: &[u8]) -> Result<()> {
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
    frame[1] = 0x80 | u8::from_usize_or_max(bytes.len());
    clock::fill_random(&mut frame[2..6]).await?;
    for (index, byte) in bytes.iter().enumerate() {
        frame[6 + index] = byte ^ frame[2 + index % 4];
    }
    send(fd, &frame[..6 + bytes.len()]).await
}

/// Receives a CNV1 message, placing every data byte in its final PNG slice.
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
            let control = &mut control[..length.to_usize_or_max()];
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
                        "namespace closed before PNG completion"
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
async fn read_png(
    fd: i32,
    nsid: u32,
    lba: u64,
    first_id: u32,
    input: &mut [u8],
) -> Result<u32> {
    let mut last_id = 0;
    for (index, chunk) in input.chunks_mut(1024 * 1024).enumerate() {
        let id = first_id
            .checked_add(
                u32::try_from(index).map_err(|_| ErrorKind::InvalidInput)?,
            )
            .ok_or(ErrorKind::InvalidInput)?;
        let offset = lba
            .checked_add(index.to_u64() * 256)
            .ok_or(ErrorKind::InvalidInput)?;
        let mut request = [0; 32];
        request[..4].copy_from_slice(b"CNV1");
        request[4] = 2;
        request[8..12].copy_from_slice(&id.to_le_bytes());
        request[12..16].copy_from_slice(&nsid.to_le_bytes());
        request[16..24].copy_from_slice(&offset.to_le_bytes());
        request[24..28].copy_from_slice(
            &u32::from_usize_or_max(chunk.len() / 4096).to_le_bytes(),
        );
        client_frame(fd, 2, &request).await?;
        request[28..32].copy_from_slice(
            &u32::from_usize_or_max(chunk.len()).to_le_bytes(),
        );
        completion(fd, &request, chunk).await?;
        last_id = id;
    }
    Ok(last_id)
}

/// Reads PNG data from CNV1 and returns CIMG model input on the result socket.
/// Source metadata is [lba, blocks, PNG bytes, nsid, first ID, width, height,
/// mode].
#[wasm_direct_core::export(namespace = "converged-image", name = "preprocess")]
pub async fn preprocess_socket(
    namespace_fd: i32,
    result_fd: i32,
    source: u32,
) -> Result<u32> {
    // SAFETY: The enclosing runner allocates this complete metadata array in
    // this guest and retains the instance through every socket completion.
    let source = unsafe {
        *core::ptr::with_exposed_provenance::<[u64; 8]>(source.to_usize())
    };
    let [
        lba,
        blocks,
        input_bytes,
        nsid,
        first_id,
        width,
        height,
        mode,
    ] = source;
    let convert =
        |value| u32::try_from(value).map_err(|_| ErrorKind::InvalidInput);
    let (blocks, input_bytes, nsid, first_id, width, height, mode) = (
        convert(blocks)?,
        convert(input_bytes)?,
        convert(nsid)?,
        convert(first_id)?,
        convert(width)?,
        convert(height)?,
        convert(mode)?,
    );
    let length = blocks.checked_mul(4096).ok_or(ErrorKind::InvalidInput)?;
    if !(1..=2048).contains(&width)
        || !(1..=2048).contains(&height)
        || mode > 1
        || input_bytes == 0
        || input_bytes > length
        || input_bytes.div_ceil(4096) != blocks
        || nsid == 0
        || first_id == 0
        || lba.checked_add(u64::from(blocks)).is_none()
        || first_id.checked_add(blocks.div_ceil(256) - 1).is_none()
    {
        bail!(
            InvalidInput,
            "image source range or output dimensions exceed supported bounds"
        );
    }
    let mut input = vec![0; length.to_usize()];
    let last_id =
        read_png(namespace_fd, nsid, lba, first_id, &mut input).await?;
    let mut ready = [0; 20];
    ready[..4].copy_from_slice(b"CINP");
    ready[4..8].copy_from_slice(&input_bytes.to_le_bytes());
    ready[8..16].copy_from_slice(&u64::from(length).to_le_bytes());
    ready[16..20].copy_from_slice(&last_id.to_le_bytes());
    send(result_fd, &ready).await?;
    let pixels = decode(&input[..input_bytes.to_usize()])?;
    let mut output = b"CIMG".to_vec();
    for value in [
        u32::try_from(pixels.width).map_err(|_| ErrorKind::InvalidData)?,
        u32::try_from(pixels.height).map_err(|_| ErrorKind::InvalidData)?,
        width,
        height,
        mode,
    ] {
        output.extend_from_slice(&value.to_le_bytes());
    }
    if mode == 0 {
        image(&pixels, width.to_usize(), height.to_usize(), &mut output);
    } else {
        mask(&pixels, width.to_usize(), height.to_usize(), &mut output);
    }
    send(result_fd, &output).await?;
    u32::try_from(output.len()).map_err(|_| ErrorKind::InvalidData.into())
}
