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
