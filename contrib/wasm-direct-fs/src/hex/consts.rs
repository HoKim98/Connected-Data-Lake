/// The lowercase hexadecimal digits of the text of an object key, in value
/// order.
pub(super) const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The shift taking bits 07:04 of a byte: the first digit of the byte.
pub(super) const HIGH: u32 = 4;

/// The mask taking bits 03:00 of a byte: the second digit of the byte.
pub(super) const LOW: u8 = 0x0f;
