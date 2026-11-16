//! Every constant this crate defines.

/// `flock` takes an exclusive lock.
pub(crate) const LOCK_EX: i32 = 2;
/// `flock` answers at once in place of waiting.
pub(crate) const LOCK_NB: i32 = 4;
/// The last bytes of a Parquet object that one read takes to find its
/// footer; a larger footer takes a second read.
pub(crate) const TAIL: u64 = 65_536;

pub(crate) mod clock {
    /// The lowercase hex digits by value.
    pub(crate) const DIGITS: &[u8; 16] = b"0123456789abcdef";
}

pub(crate) mod group {
    /// The most staged objects, and the most staged rows, a batch keeps open up
    /// to its barrier; the others become durable right after their write and
    /// close.
    pub(crate) const OPEN: usize = 256;
}

pub(crate) mod host {
    /// The most bytes a host file that reports a zero size streams.
    pub(crate) const DRAIN: u64 = 64 << 20;

    /// The most host files one import streams side by side.
    pub(crate) const PARALLEL: usize = 16;

    /// The most host files one group commit of an import takes.
    pub(crate) const BATCH: usize = 128;
}

pub(crate) mod key {
    /// The SHA-256 initial state words (FIPS 180-4, 5.3.3).
    pub(crate) const INITIAL: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    pub(crate) const BLOCK: usize = 64;
}

pub(crate) mod layout {
    pub(crate) const SUFFIX: &str = ".parquet";
    pub(crate) const BUCKETS: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
}

pub(crate) mod lock {
    pub(crate) const ATTEMPTS: u32 = 20_000;
}

/// Resident filesystem queue settings.
#[cfg(feature = "memory")]
pub(crate) mod memory {
    pub(crate) const ROOT: &str = "edma-memory:";
    pub(crate) const REQUESTS: i32 = 64;
    pub(crate) const REPLIES: i32 = 1;
    pub(crate) const DIRECTORY_MODE: u32 = 0o700;
}

pub(crate) mod object {
    pub(crate) const ALGORITHM: &str = "sha256";

    /// An object past this age is republished before a row write reuses it.
    pub(crate) const STALE: i64 = 3_600_000_000;

    /// `collect` removes unreferenced objects past this age.
    pub(crate) const RETAIN: i64 = 7_200_000_000;

    /// The largest object whose staged write runs side by side with the look
    /// at its standing copy: a larger one looks first, so a fresh copy spares
    /// its write.
    pub(crate) const OVERLAP: u64 = 1 << 16;

    /// The most publishes and row reads one batch keeps in flight.
    pub(crate) const WIDTH: usize = 32;

    /// The largest span one host read moves; larger reads run in parts.
    pub(crate) const PART: u64 = 1 << 20;

    /// The largest span that gets its whole room in one reservation before
    /// the reads; a longer span grows part by part.
    pub(crate) const RESERVE: u64 = 1 << 26;
}

pub(crate) mod parquet {
    /// The bytes that open and close a Parquet file.
    pub(crate) const MAGIC: &[u8; 4] = b"PAR1";

    /// The physical type of a 32-bit integer column.
    pub(crate) const INT32: i32 = 1;
    /// The physical type of a 64-bit integer column.
    pub(crate) const INT64: i32 = 2;
    /// The physical type of a variable-length bytes column.
    pub(crate) const BYTE_ARRAY: i32 = 6;
}

pub(crate) mod stage {
    /// The most fsyncs one barrier keeps in flight.
    pub(crate) const BARRIER: usize = 64;
}

pub(crate) mod stats {
    use crate::parquet::Kind;

    pub(crate) const SCHEMA: [(&str, Kind); 9] = [
        ("at", Kind::Micros),
        ("command", Kind::Text),
        ("name", Kind::Text),
        ("destination", Kind::Text),
        ("offset", Kind::Integer),
        ("length", Kind::Integer),
        ("elapsed", Kind::Integer),
        ("outcome", Kind::Text),
        ("object", Kind::Text),
    ];

    pub(crate) const BATCH: usize = 256;
    pub(crate) const AGE: i64 = 1_000_000;

    /// The bytes of room for each text column of a batch: [`BATCH`] names or
    /// object keys of 64 bytes.
    pub(crate) const TEXT_ROOM: usize = BATCH * 64;
}

#[cfg(feature = "store")]
pub(crate) mod store {
    /// Directory of the home directory that holds the user's cache.
    pub(crate) const CACHE: &str = ".cache";

    /// Directory of the user's cache that holds the default root.
    pub(crate) const ROOT: &str = "wasm-direct-fs";

    /// Bytes a [`Writer`] hands over at once.
    pub(crate) const WRITER_PART: usize = 1 << 20;
}

pub(crate) mod table {
    use crate::parquet::Kind;

    /// The row columns; a row that carries its contents holds all seven, and
    /// a row whose contents live under `objects/` the first six.
    pub(crate) const SCHEMA: [(&str, Kind); 7] = [
        ("name", Kind::Text),
        ("algorithm", Kind::Text),
        ("object", Kind::Text),
        ("size", Kind::Integer),
        ("created", Kind::Millis),
        ("modified", Kind::Millis),
        ("contents", Kind::Binary),
    ];

    /// The largest contents a row carries itself: one staged file and one
    /// fsync per write, and a read of the row alone.
    pub(crate) const INLINE: u64 = 4096;

    /// The bytes one row read asks for: a row that carries [`INLINE`] bytes
    /// fits with a name of up to 3 KiB.
    pub(crate) const ROW_READ: u64 = 8192;
}

pub(crate) mod thrift {
    /// The compact-protocol type of a `true` field.
    pub(crate) const TRUE: u8 = 1;
    /// The compact-protocol type of a `false` field.
    pub(crate) const FALSE: u8 = 2;
    /// The compact-protocol type of an `i8` field.
    pub(crate) const BYTE: u8 = 3;
    /// The compact-protocol type of an `i16` field.
    pub(crate) const I16: u8 = 4;
    /// The compact-protocol type of an `i32` field.
    pub(crate) const I32: u8 = 5;
    /// The compact-protocol type of an `i64` field.
    pub(crate) const I64: u8 = 6;
    /// The compact-protocol type of a `double` field.
    pub(crate) const DOUBLE: u8 = 7;
    /// The compact-protocol type of a binary or string field.
    pub(crate) const BINARY: u8 = 8;
    /// The compact-protocol type of a list field.
    pub(crate) const LIST: u8 = 9;
    /// The compact-protocol type of a set field.
    pub(crate) const SET: u8 = 10;
    /// The compact-protocol type of a map field.
    pub(crate) const MAP: u8 = 11;
    /// The compact-protocol type of a struct field.
    pub(crate) const STRUCT: u8 = 12;

    /// The list size nibble that sends the size as a varint of its own.
    pub(crate) const LONG_LIST: u8 = 15;
    /// The deepest struct nesting a [`Cursor`](crate::thrift::Cursor)
    /// follows.
    pub(crate) const DEPTH: usize = 8;
}

#[cfg(feature = "works")]
pub(crate) mod works {
    pub(crate) const CHUNK: u64 = 1 << 16;
}
