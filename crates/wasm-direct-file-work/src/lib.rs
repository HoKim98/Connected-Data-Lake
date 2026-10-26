//! File work carried by the controller and the browser.
#![feature(type_alias_impl_trait)]
#![no_std]

mod bzip;
mod consts;
mod decode;
mod inflate;
mod xz;
mod zip;
mod zstd;

use consts::*;
use wasm_direct_core as _;

// 교시: "브라우저에서 실행 시, 즉 \"원격으로 실행\" 옵션을 비활성화하면
// 동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
#[wasm_direct_core::export(namespace = "files", name = "gzip")]
async fn gzip(
    input: usize,
    length: usize,
    output: usize,
    capacity: usize,
) -> wasm_direct_core::result::Result<usize> {
    // SAFETY: the file worker lends distinct input and output extents in
    // this instance's linear memory until this one work returns.
    let input =
        unsafe { core::slice::from_raw_parts(input as *const u8, length) };
    let output =
        unsafe { core::slice::from_raw_parts_mut(output as *mut u8, capacity) };
    Ok(polyasm_entry(GZIP, 0, input, output))
}

// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이
// 가능해야 하며" "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
#[wasm_direct_core::export(namespace = "files", name = "copy")]
async fn copy(
    input: usize,
    length: usize,
    output: usize,
    capacity: usize,
) -> wasm_direct_core::result::Result<usize> {
    // SAFETY: the file worker owns both extents until this work returns.
    let input =
        unsafe { core::slice::from_raw_parts(input as *const u8, length) };
    let output =
        unsafe { core::slice::from_raw_parts_mut(output as *mut u8, capacity) };
    Ok(polyasm_entry(COPY, 0, input, output))
}

// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
#[wasm_direct_core::export(namespace = "files", name = "decode")]
async fn decode(
    operation: usize,
    context: usize,
    input: usize,
    length: usize,
    output: usize,
    capacity: usize,
) -> wasm_direct_core::result::Result<usize> {
    // SAFETY: one file worker owns the aligned context and disjoint extents
    // from DECODE_START through DECODE_END, before releasing this instance.
    let input =
        unsafe { core::slice::from_raw_parts(input as *const u8, length) };
    let output =
        unsafe { core::slice::from_raw_parts_mut(output as *mut u8, capacity) };
    let size = polyasm_entry(operation, context, input, output);
    if size == 0 {
        return Err(wasm_direct_core::error::ErrorKind::InvalidData.into());
    }
    Ok(size)
}

// 교시: "해당 명령을 로컬에서 polyasm32/64 타겟으로 오프로딩해
// eDMA + ePipe 조합으로 실행할 수 있어야 한다."
pub fn polyasm_entry(
    operation: usize,
    context: usize,
    input: &[u8],
    output: &mut [u8],
) -> usize {
    if operation == COPY {
        for index in 0..input.len() {
            output[index] = input[index];
        }
        input.len()
    } else if operation == GZIP {
        compress(input, output)
    } else if matches!(operation, ZIP_START | ZIP_STEP) {
        // SAFETY: the host owns one aligned context for the complete archive.
        unsafe { zip::run(operation, context, input, output) }
    } else if matches!(operation, BZIP_START | BZIP | BZIP_END) {
        // SAFETY: this worker owns the stream and its allocation arena.
        unsafe { bzip::run(operation, context, input, output) }
    } else if matches!(operation, XZ_START | XZ | XZ_END) {
        // SAFETY: this worker owns the decoder through its final call.
        unsafe { xz::run(operation, context, input, output) }
    } else {
        // SAFETY: the host reserves CONTEXT_BYTES at an aligned address for
        // this instance, then calls START, DECODE and END in that order.
        unsafe { decode::run(operation, context, input, output) }
    }
}

// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이
// 가능해야 하며" "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
// Each input extent becomes one gzip member. Concatenated members preserve
// the archive stream while keeping the input and output extents bounded.
fn compress(input: &[u8], output: &mut [u8]) -> usize {
    for index in 0..GZIP_HEADER.len() {
        output[index] = GZIP_HEADER[index];
    }
    let mut bits = Bits {
        output,
        offset: GZIP_HEADER.len(),
        value: 0,
        count: 0,
    };
    bits.write(FINAL_FIXED_BLOCK, BLOCK_BITS);
    let mut heads = [0_usize; HASH_ENTRIES];
    let mut position = 0;
    while position < input.len() {
        let mut length = 0;
        let mut distance = 0;
        if position + MATCH_MIN <= input.len() {
            let hash = ((usize::from(input[position]) * HASH_MULTIPLIER
                + usize::from(input[position + 1]))
                * HASH_MULTIPLIER
                + usize::from(input[position + 2]))
                & (HASH_ENTRIES - 1);
            let previous = heads[hash];
            heads[hash] = position + 1;
            if previous != 0 {
                let previous = previous - 1;
                distance = position - previous;
                if distance <= WINDOW {
                    while length < MATCH_MAX
                        && position + length < input.len()
                        && input[previous + length] == input[position + length]
                    {
                        length += 1;
                    }
                }
            }
        }
        if length >= MATCH_MIN {
            let mut code = 0;
            while code + 1 < LENGTH_BASE.len()
                && length >= LENGTH_BASE[code + 1]
            {
                code += 1;
            }
            // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고"
            // Length symbols use their own fixed codes and widths.
            bits.write(
                LENGTH_CODES[code],
                if code < LENGTH_SHORT_CODES {
                    BYTE_BITS - 1
                } else {
                    BYTE_BITS
                },
            );
            bits.write(length - LENGTH_BASE[code], LENGTH_BITS[code]);
            let mut code = 0;
            while code + 1 < DISTANCE_BASE.len()
                && distance >= DISTANCE_BASE[code + 1]
            {
                code += 1;
            }
            bits.write(DISTANCE_CODES[code], FIXED_DISTANCE_BITS);
            bits.write(distance - DISTANCE_BASE[code], DISTANCE_BITS[code]);
            position += length;
        } else {
            bits.literal(usize::from(input[position]));
            position += 1;
        }
    }
    bits.write(END_CODE, END_BITS);
    if bits.count != 0 {
        bits.output[bits.offset] = bits.value as u8;
        bits.offset += 1;
    }
    let end = bits.offset;
    let mut crc = u32::MAX;
    for byte in input {
        crc ^= u32::from(*byte);
        for _ in 0..BYTE_BITS {
            crc = (crc >> 1) ^ (CRC_POLYNOMIAL & 0_u32.wrapping_sub(crc & 1));
        }
    }
    for (index, byte) in (!crc).to_le_bytes().into_iter().enumerate() {
        bits.output[end + index] = byte;
    }
    for (index, byte) in
        (input.len() as u32).to_le_bytes().into_iter().enumerate()
    {
        bits.output[end + size_of::<u32>() + index] = byte;
    }
    end + GZIP_TRAILER
}

// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이
// 가능해야 하며"
struct Bits<'a> {
    output: &'a mut [u8],
    offset: usize,
    value: usize,
    count: usize,
}

impl Bits<'_> {
    fn write(&mut self, value: usize, count: usize) {
        self.value |= value << self.count;
        self.count += count;
        while self.count >= BYTE_BITS {
            self.output[self.offset] = self.value as u8;
            self.offset += 1;
            self.value >>= BYTE_BITS;
            self.count -= BYTE_BITS;
        }
    }

    fn literal(&mut self, value: usize) {
        let count = if value < FIXED_SHORT_END {
            BYTE_BITS
        } else {
            BYTE_BITS + 1
        };
        self.write(LITERAL_CODES[value], count);
    }
}
