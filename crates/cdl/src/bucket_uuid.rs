use uuid::{Builder, Uuid};
use wasm_direct_core::primitive::{BigPrimitive, ShortPrimitive};

/// Creates an RFC 9562 version 7 bucket identifier.
#[inline]
pub(super) const fn new_v7(
    seconds: u64,
    subsec_nanos: u32,
    random: [u8; 10],
) -> Uuid {
    let millis = seconds
        .saturating_mul(1000)
        .saturating_add(u64::from_usize(subsec_nanos.to_usize()) / 1_000_000);
    Builder::from_unix_timestamp_millis(millis, &random).into_uuid()
}

#[cfg(test)]
mod tests {
    use uuid::{Variant, Version};

    use super::*;

    #[test]
    fn version_variant_and_timestamp_are_preserved() {
        let uuid = new_v7(
            1_700_000_000,
            123_456_789,
            [0x3c, 0x5a, 1, 2, 3, 4, 5, 6, 7, 8],
        );

        assert_eq!(uuid.get_version(), Some(Version::SortRand));
        assert_eq!(uuid.get_variant(), Variant::RFC4122);
        assert_eq!(
            uuid.get_timestamp().unwrap().to_unix(),
            (1_700_000_000, 123_000_000),
        );
    }

    #[test]
    fn identifiers_sort_by_millisecond() {
        let random = [0; 10];
        let earlier = new_v7(1_700_000_000, 123_000_000, random);
        let later = new_v7(1_700_000_000, 124_000_000, random);

        assert!(earlier < later);
    }

    #[test]
    fn random_payload_changes_the_identifier() {
        let first = new_v7(1_700_000_000, 123_000_000, [0; 10]);
        let second = new_v7(1_700_000_000, 123_000_000, [u8::MAX; 10]);

        assert_ne!(first, second);
        assert_eq!(first.as_bytes()[6] >> 4, 7);
        assert_eq!(first.as_bytes()[8] >> 6, 2);
        assert_eq!(second.as_bytes()[6] >> 4, 7);
        assert_eq!(second.as_bytes()[8] >> 6, 2);
    }
}
