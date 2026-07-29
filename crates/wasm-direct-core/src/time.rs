use jiff::Timestamp;
use zerocopy::{Immutable, KnownLayout};

use crate::primitive::SignedPrimitive;

/// A FFI-safe duration or timestamp.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    KnownLayout,
    Immutable,
)]
#[repr(C)]
pub struct Duration {
    pub secs: i64,
    pub nsecs: i32,
}

impl Duration {
    pub const UNIX_EPOCH: Self = Self { secs: 0, nsecs: 0 };

    /// Creates a new [`Duration`] without any validation.
    #[inline]
    pub const fn new_unchecked(secs: i64, nsecs: i32) -> Self {
        Self { secs, nsecs }
    }
}

const impl From<Duration> for ::core::time::Duration {
    #[inline]
    fn from(value: Duration) -> Self {
        let Duration { secs, nsecs } = value;
        ::core::time::Duration::new(secs.to_unsigned(), nsecs.to_unsigned())
    }
}

impl TryFrom<Duration> for Timestamp {
    type Error = ::jiff::Error;

    #[inline]
    fn try_from(value: Duration) -> Result<Self, Self::Error> {
        Timestamp::new(value.secs, value.nsecs)
    }
}
