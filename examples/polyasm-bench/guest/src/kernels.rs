//! The three academic kernels and the inputs they read.
//!
//! Every input is built at compile time by a `const fn` here and named in
//! [`crate::consts`], so each engine reads the same bytes from its read-only
//! data and a measured work spends its time in the kernel alone. The runner
//! links this module too, and its `kernel-data` command writes the same
//! inputs and the answers these kernels compute over them.

use wasm_direct_core::primitive::ShortPrimitive;

use crate::consts::{
    CRC_BYTES, CRC_POLYNOMIAL, CRC_TABLE, ELEMENTS, GATHER_ELEMENTS,
    GATHER_MULTIPLIER, GATHER_OFFSET, GATHER_START, GATHER_STRIDE,
    HAYSTACK_BYTES,
};

/// Answers `line` repeated until the haystack is full, its last copy cut
/// where the haystack ends.
pub const fn repeat(line: &[u8]) -> [u8; HAYSTACK_BYTES] {
    let mut bytes = [0; HAYSTACK_BYTES];
    let mut index = 0;
    while index < HAYSTACK_BYTES {
        bytes[index] = line[index % line.len()];
        index += 1;
    }
    bytes
}

/// Answers the CRC-32 input: byte `i` is `73 i + 29 (i >> 8) + 19`, modulo
/// 256.
///
/// The low byte of `i` and the byte above it are two wrapping counters, so
/// every product is taken modulo 256 exactly as the formula says.
pub const fn crc_input() -> [u8; CRC_BYTES] {
    let mut bytes = [0; CRC_BYTES];
    let mut low = 0_u8;
    let mut high = 0_u8;
    let mut index = 0;
    while index < CRC_BYTES {
        bytes[index] = low
            .wrapping_mul(73)
            .wrapping_add(19)
            .wrapping_add(high.wrapping_mul(29));
        low = low.wrapping_add(1);
        if low == 0 {
            high = high.wrapping_add(1);
        }
        index += 1;
    }
    bytes
}

/// Answers the lookup table of the reflected CRC-32/ISO-HDLC polynomial.
pub const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut entry = 0_u32;
    let mut index = 0;
    while index < table.len() {
        let mut word = entry;
        let mut bit = 0;
        while bit < 8 {
            word =
                (word >> 1) ^ (CRC_POLYNOMIAL & 0_u32.wrapping_sub(word & 1));
            bit += 1;
        }
        table[index] = word;
        entry += 1;
        index += 1;
    }
    table
}

/// Answers CRC-32/ISO-HDLC of `bytes`: reflected, with the initial value and
/// the final XOR both `0xffffffff`.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        let [low, ..] = crc.to_le_bytes();
        crc = CRC_TABLE[usize::from(low ^ byte)] ^ (crc >> 8);
    }
    !crc
}

/// Answers `i mod period` for every element `i`, as binary64.
///
/// Every value is a small integer, so every product and every partial sum of
/// the dot product over two such operands is exact in binary64 and each
/// engine answers the same sum bit for bit.
pub const fn periodic(period: f64) -> [f64; ELEMENTS] {
    let mut values = [0.0; ELEMENTS];
    let mut value = 0.0;
    let mut index = 0;
    while index < ELEMENTS {
        values[index] = value;
        value += 1.0;
        if value >= period {
            value = 0.0;
        }
        index += 1;
    }
    values
}

/// Answers the binary64 dot product of `left` and `right`.
pub fn dot(left: &[f64], right: &[f64]) -> f64 {
    let mut sum = 0.0;
    for (&left, &right) in left.iter().zip(right) {
        sum += left * right;
    }
    sum
}

/// Answers the gather values: element `i` is `0x9e3779b9 i + 0x7f4a7c15`,
/// wrapping.
pub const fn gather_values() -> [u32; ELEMENTS] {
    let mut values = [0; ELEMENTS];
    let mut element = 0_u32;
    let mut index = 0;
    while index < ELEMENTS {
        values[index] = element
            .wrapping_mul(GATHER_MULTIPLIER)
            .wrapping_add(GATHER_OFFSET);
        element += 1;
        index += 1;
    }
    values
}

/// Answers the gather permutation: index `i` is `2053 i + 17` modulo 4096.
///
/// 2053 is odd, so the walk visits every element exactly once.
pub const fn gather_indices() -> [u32; ELEMENTS] {
    let mut indices = [0; ELEMENTS];
    let mut element = 0_u32;
    let mut index = 0;
    while index < ELEMENTS {
        indices[index] =
            (element * GATHER_STRIDE + GATHER_START) % GATHER_ELEMENTS;
        element += 1;
        index += 1;
    }
    indices
}

/// Answers the wrapping sum of `values` read in the order `indices` names.
pub fn gather(values: &[u32], indices: &[u32]) -> u32 {
    let mut sum = 0_u32;
    for &index in indices {
        sum = sum.wrapping_add(values[index.to_usize()]);
    }
    sum
}
