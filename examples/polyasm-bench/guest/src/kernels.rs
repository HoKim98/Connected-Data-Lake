//! Fixed inputs and independent oracles for X-ACADEMIC-KERNELS.
//! Input construction and oracle evaluation occur at compile time. The work
//! wrappers time the algorithm, black boxes and comparison with its oracle.

const fn crc_input() -> [u8; 65_536] {
    let mut bytes = [0; 65_536];
    let mut i = 0;
    while i < bytes.len() {
        bytes[i] = ((i * 73 + 19 + (i >> 8) * 29) & 255) as u8;
        i += 1;
    }
    bytes
}

pub(super) const CRC_INPUT: [u8; 65_536] = crc_input();

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        let mut word = i as u32;
        let mut bit = 0;
        while bit < 8 {
            word = (word >> 1) ^ (0xedb8_8320 & 0_u32.wrapping_sub(word & 1));
            bit += 1;
        }
        table[i] = word;
        i += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = crc_table();

/// CRC-32/ISO-HDLC, reflected, with initial and final XOR 0xffffffff.
pub(super) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc = CRC_TABLE[((crc ^ u32::from(byte)) & 255) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Bit-by-bit reference: it neither reads nor constructs the lookup table.
pub(super) const fn crc32_reference(bytes: &[u8], count: usize) -> u32 {
    let mut crc = u32::MAX;
    let mut i = 0;
    while i < count {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        i += 1;
    }
    !crc
}

pub(super) const CRC_EXPECTED_256: u32 = crc32_reference(&CRC_INPUT, 256);
#[allow(long_running_const_eval)]
pub(super) const CRC_EXPECTED_65536: u32 = crc32_reference(&CRC_INPUT, 65_536);

const fn dot_input(period: usize) -> [f64; 4_096] {
    let mut values = [0.0; 4_096];
    let mut i = 0;
    while i < values.len() {
        values[i] = (i % period) as f64;
        i += 1;
    }
    values
}

pub(super) const DOT_LEFT: [f64; 4_096] = dot_input(17);
pub(super) const DOT_RIGHT: [f64; 4_096] = dot_input(13);

const fn integer_dot_reference() -> u64 {
    let mut sum = 0;
    let mut i = 0_u64;
    while i < 4_096 {
        sum += (i % 17) * (i % 13);
        i += 1;
    }
    sum
}

pub(super) const DOT_EXPECTED: u64 = integer_dot_reference();

/// Every product is at most192 and every partial sum is below786432.
/// Binary64 therefore represents every multiplication and sum exactly.
pub(super) fn dot(left: &[f64], right: &[f64]) -> f64 {
    let mut sum = 0.0;
    for (&left, &right) in left.iter().zip(right) {
        sum += left * right;
    }
    sum
}

const fn gather_input() -> [u32; 4_096] {
    let mut values = [0; 4_096];
    let mut i = 0;
    while i < values.len() {
        values[i] = (i as u32)
            .wrapping_mul(0x9e37_79b9)
            .wrapping_add(0x7f4a_7c15);
        i += 1;
    }
    values
}

const fn gather_indices() -> [u32; 4_096] {
    let mut indices = [0; 4_096];
    let mut i = 0;
    while i < indices.len() {
        indices[i] = ((i * 2_053 + 17) & 4_095) as u32;
        i += 1;
    }
    indices
}

pub(super) const GATHER_INPUT: [u32; 4_096] = gather_input();
pub(super) const GATHER_INDICES: [u32; 4_096] = gather_indices();
// 2053 is odd, so multiplication by2053 is invertible modulo4096. The
// gathered sum is the sequential sum; this closed form never gathers.
pub(super) const GATHER_EXPECTED: u32 = 0x9e37_79b9_u32
    .wrapping_mul(4_095 * 4_096 / 2)
    .wrapping_add(0x7f4a_7c15_u32.wrapping_mul(4_096));

pub(super) fn gather(values: &[u32], indices: &[u32]) -> u32 {
    let mut sum = 0_u32;
    for &index in indices {
        sum = sum.wrapping_add(values[index as usize]);
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_standard_vector_and_independent_bitwise_oracle() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32_reference(b"123456789", 9), 0xcbf4_3926);
        assert_eq!(crc32(&CRC_INPUT[..256]), CRC_EXPECTED_256);
        assert_eq!(crc32(&CRC_INPUT), CRC_EXPECTED_65536);
        assert_eq!(crc32(&[]), 0);
    }

    #[test]
    fn dot_matches_exact_integer_reference() {
        assert_eq!(dot(&DOT_LEFT, &DOT_RIGHT), DOT_EXPECTED as f64);
        assert!(DOT_EXPECTED < 786_432);
        assert_eq!(dot(&[1.0, 2.0, 3.0], &[4.0, 5.0, 6.0]), 32.0);
    }

    #[test]
    fn gather_is_a_bijection_and_matches_sequential_sum() {
        let mut seen = [false; 4_096];
        for &index in &GATHER_INDICES {
            let index = index as usize;
            assert!(!seen[index]);
            seen[index] = true;
        }
        assert!(seen.iter().all(|&present| present));
        let sequential = GATHER_INPUT
            .iter()
            .fold(0_u32, |sum, &value| sum.wrapping_add(value));
        assert_eq!(sequential, GATHER_EXPECTED);
        assert_eq!(gather(&GATHER_INPUT, &GATHER_INDICES), sequential);
    }
}
