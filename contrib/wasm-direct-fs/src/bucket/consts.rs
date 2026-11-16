/// The 32 bucket names in index order: the ten decimal digits, then the
/// first 22 lowercase letters.
pub(super) const BUCKETS: &str = "0123456789abcdefghijklmnopqrstuv";

/// Bits 04:00 of the segment value, the Bucket Index.
pub(super) const MASK: u8 = 0b1_1111;

/// The start of the segment value.
pub(super) const OFFSET: u32 = 2_166_136_261;

/// The multiplier of the segment value.
pub(super) const PRIME: u32 = 16_777_619;
