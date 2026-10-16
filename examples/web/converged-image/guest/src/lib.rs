//! Decodes selected PNG images into model inputs inside a WebAssembly guest.

#![feature(type_alias_impl_trait)]

use std::io::Cursor;

use wasm_direct_core::{
    builtins::socket,
    error::{ErrorKind, bail},
    primitive::U64Primitive,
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
    let value = ((index as f32 + 0.5) * source as f32 / target as f32 - 0.5)
        .clamp(0.0, (source - 1) as f32);
    let lower = value.floor() as usize;
    (lower, (lower + 1).min(source - 1), value - lower as f32)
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
                output.push(value.round() as u8);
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

/// Receives PNG bytes and returns a CIMG header followed by model input.
/// Mode zero produces RGB and CHW float32; mode one produces a binary mask.
#[wasm_direct_core::export(namespace = "converged-image", name = "preprocess")]
pub async fn preprocess_socket(
    fd: i32,
    input_bytes: u32,
    width: u32,
    height: u32,
    mode: u32,
) -> Result<u32> {
    if !(1..=2048).contains(&width) || !(1..=2048).contains(&height) || mode > 1
    {
        bail!(
            InvalidInput,
            "output dimensions or mode exceed supported bounds"
        );
    }
    let mut input = vec![0; input_bytes as usize];
    let mut filled = 0;
    while filled < input.len() {
        let received = unsafe {
            socket::recv_raw(
                fd,
                input[filled..].as_mut_ptr().cast(),
                (input.len() - filled).to_u64(),
                false,
            )
            .await?
        };
        let received =
            usize::try_from(received).map_err(|_| ErrorKind::InvalidData)?;
        if received == 0 || received > input.len() - filled {
            bail!(UnexpectedEof, "PNG input ended before its declared length");
        }
        filled += received;
    }
    let pixels = decode(&input)?;
    let mut output = b"CIMG".to_vec();
    for value in [
        pixels.width as u32,
        pixels.height as u32,
        width,
        height,
        mode,
    ] {
        output.extend_from_slice(&value.to_le_bytes());
    }
    if mode == 0 {
        image(&pixels, width as usize, height as usize, &mut output);
    } else {
        mask(&pixels, width as usize, height as usize, &mut output);
    }
    let mut sent = 0;
    while sent < output.len() {
        let completed = socket::send(
            &output[sent..],
            fd,
            (output.len() - sent).to_u64(),
            false,
        )
        .await?;
        let completed =
            usize::try_from(completed).map_err(|_| ErrorKind::InvalidData)?;
        if completed == 0 || completed > output.len() - sent {
            bail!(WriteZero, "model output made incomplete progress");
        }
        sent += completed;
    }
    u32::try_from(output.len()).map_err(|_| ErrorKind::InvalidData.into())
}
