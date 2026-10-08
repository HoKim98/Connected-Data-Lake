//! A compact PNG encoder: 8-bit RGB, zlib stream of stored deflate blocks.
//! The viewer writes its shots with it.

use alloc::vec::Vec;

use wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};

use crate::consts::png::{
    ADLER_BLOCK, ADLER_MODULUS, CRC_POLYNOMIAL, CRC_TABLE, SIGNATURE,
    STORED_MAX,
};

/// Encodes `rgb` (packed RGB8, row-major) as a PNG image.
pub fn encode_rgb(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    let row = width.to_usize() * 3;
    let rows = height.to_usize();
    let mut raw = Vec::with_capacity((row + 1) * rows);
    for line in rgb.chunks_exact(row.max(1)).take(rows) {
        raw.push(0);
        raw.extend_from_slice(line);
    }

    let mut header = Vec::with_capacity(13);
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);

    let mut out =
        Vec::with_capacity(raw.len() + raw.len() / STORED_MAX * 5 + 64);
    out.extend_from_slice(&SIGNATURE);
    chunk(&mut out, b"IHDR", &header);
    chunk(&mut out, b"IDAT", &zlib_stored(&raw));
    chunk(&mut out, b"IEND", &[]);
    out
}

/// `data` as a zlib stream of stored deflate blocks.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(data.len() + data.len() / STORED_MAX * 5 + 16);
    out.extend_from_slice(&[0x78, 0x01]);
    let mut blocks = data.chunks(STORED_MAX).peekable();
    if blocks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(block) = blocks.next() {
        let last = u8::from(blocks.peek().is_none());
        let length = block.len().to_u64().low_half().low_half();
        out.push(last);
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// Appends one PNG chunk: length, kind, data and CRC-32.
fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&data.len().to_u64().low_half().to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// The Adler-32 sum of `data`.
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for block in data.chunks(ADLER_BLOCK) {
        for &byte in block {
            a += u32::from(byte);
            b += a;
        }
        a %= ADLER_MODULUS;
        b %= ADLER_MODULUS;
    }
    (b << 16) | a
}

/// The CRC-32 table [`CRC_TABLE`] holds, one entry per byte value.
pub(crate) const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut value: u32 = 0;
    while value < 256 {
        let mut crc = value;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                CRC_POLYNOMIAL ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[value.to_usize()] = crc;
        value += 1;
    }
    table
}

/// The CRC-32 of `data`.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        let index = ((crc ^ u32::from(byte)) & 0xff).to_usize();
        crc = CRC_TABLE[index] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}
