//! The bucket directory of a name segment.

mod consts;

use core::ops::Deref;

use self::consts::{BUCKETS, MASK, OFFSET, PRIME};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The bucket directory of a name segment: a decimal digit or one of the
/// first 22 lowercase letters, selected by bits 04:00 of the segment value.
pub struct Bucket {
    name: &'static str,
}

impl Bucket {
    /// Answers the bucket of `segment`. The segment value starts at
    /// 2,166,136,261, takes each byte of the segment by exclusive OR, and
    /// keeps the low 32 bits of its product with 16,777,619 after each byte.
    pub fn of(segment: &str) -> Self {
        let value = segment.bytes().fold(OFFSET, |value, byte| {
            (value ^ u32::from(byte)).wrapping_mul(PRIME)
        });
        let [low, ..] = value.to_le_bytes();
        Self::at(usize::from(low & MASK))
    }

    /// Answers the 32 buckets of a table directory in index order.
    pub fn every() -> impl Iterator<Item = Self> {
        (0..BUCKETS.len()).map(Self::at)
    }

    fn at(index: usize) -> Self {
        Self {
            name: &BUCKETS[index..=index],
        }
    }
}

impl Deref for Bucket {
    type Target = str;

    fn deref(&self) -> &str {
        self.name
    }
}

#[cfg(test)]
mod cases {
    use super::Bucket;

    #[test]
    fn buckets_of_segments() {
        for (segment, bucket) in [
            ("downloads", "u"),
            ("installers.tsv", "b"),
            ("manifest-linux-aarch64.json", "h"),
            ("manifest.json", "8"),
            ("orders", "c"),
        ] {
            assert_eq!(&*Bucket::of(segment), bucket);
        }
    }

    #[test]
    fn every_bucket() {
        assert!(
            Bucket::every()
                .map(|bucket| bucket.as_bytes()[0])
                .eq(*b"0123456789abcdefghijklmnopqrstuv")
        );
    }
}
