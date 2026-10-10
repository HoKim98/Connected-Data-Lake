//! Every constant this crate defines.

/// Constants of [`crate::link`].
pub(crate) mod link {
    /// The bytes of the length before every payload.
    pub(crate) const LENGTH_BYTES: usize = 8;
}

/// Constants of [`crate::measure`].
#[cfg(feature = "works")]
pub(crate) mod measure {
    /// The stored file of the joined rows the store medium carries.
    pub(crate) const ANSWER: &str = "answer.pcf";

    /// The stored file of the delta the store medium carries.
    pub(crate) const DELTA: &str = "delta.pcf";

    /// The stored file of the snapshot the store medium carries.
    pub(crate) const SNAPSHOT: &str = "snapshot.pcf";
}

/// Constants of [`crate::snapshot`].
pub(crate) mod snapshot {
    /// The position of the change count inside a delta header.
    pub(crate) const COUNT_OFFSET: usize = 20;

    /// The bytes of a delta header: magic, sequence, minimum and count.
    pub(crate) const DELTA_HEADER: usize = 28;

    /// The bytes every delta opens with.
    pub(crate) const DELTA_MAGIC: [u8; 4] = *b"PCD1";

    /// The bytes of one joined row.
    pub(crate) const JOINED_BYTES: usize = 40;

    /// The key presence byte of a NULL key.
    pub(crate) const KEY_ABSENT: u8 = 0;

    /// The key presence byte of a present key.
    pub(crate) const KEY_PRESENT: u8 = 1;

    /// The bytes of the header of joined rows: magic and count.
    pub(crate) const ROWS_HEADER: usize = 12;

    /// The bytes joined rows open with.
    pub(crate) const ROWS_MAGIC: [u8; 4] = *b"PCR1";

    /// The tag of a left delete.
    pub(crate) const TAG_LEFT_DELETE: u8 = 2;

    /// The tag of a left upsert.
    pub(crate) const TAG_LEFT_UPSERT: u8 = 0;

    /// The tag of a right delete.
    pub(crate) const TAG_RIGHT_DELETE: u8 = 3;

    /// The tag of a right upsert.
    pub(crate) const TAG_RIGHT_UPSERT: u8 = 1;

    /// The bytes of one upsert, the longest change.
    pub(crate) const UPSERT_BYTES: usize = 26;
}

/// Constants of [`crate::stdio`].
#[cfg(feature = "stdio")]
pub(crate) mod stdio {
    /// The bytes one read of standard input asks for.
    pub(crate) const INPUT_CHUNK: u64 = 65_536;

    /// The byte that ends one output line.
    pub(crate) const NEWLINE: u8 = b'\n';
}

/// Constants of [`crate::workload`].
pub(crate) mod workload {
    /// Every 11th rewritten left row of a spread cycle is deleted.
    pub(crate) const DELETE_EVERY: u64 = 11;

    /// The upper minimum of a spread cycle.
    pub(crate) const HIGH_MINIMUM: i64 = 400;

    /// The lower minimum of a spread cycle.
    pub(crate) const LOW_MINIMUM: i64 = 100;

    /// Every 97th left row carries a NULL key.
    pub(crate) const NULL_EVERY: u64 = 97;

    /// The cycles of one minimum phase.
    pub(crate) const PHASE_CYCLES: u64 = 3;

    /// The value of the left row a point cycle inserts, before the cycle.
    pub(crate) const POINT_INSERT_VALUE: i64 = 3_333;

    /// The key a point cycle moves right row 0 to and inserts on.
    pub(crate) const POINT_KEY: u64 = 1;

    /// The minimum of an open point cycle.
    pub(crate) const POINT_OPEN: i64 = 0;

    /// The value of right row 0 after a point cycle, before the cycle.
    pub(crate) const POINT_RIGHT_VALUE: i64 = 200;

    /// The minimum of a selective point cycle.
    pub(crate) const POINT_SELECTIVE: i64 = 1_000_000;

    /// The key left row 0 takes on even point cycles.
    pub(crate) const POINT_SWING_KEY: u64 = 2;

    /// The value of left row 0 after a point cycle, before the cycle.
    pub(crate) const POINT_SWING_VALUE: i64 = 54_321;

    /// Right values cycle through `1..=7`.
    pub(crate) const RIGHT_VALUE_MODULUS: u64 = 7;

    /// Left values cycle through `0..1000`.
    pub(crate) const VALUE_MODULUS: u64 = 1_000;
}
