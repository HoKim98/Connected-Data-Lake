//! The names of the answers of a static directory.

/// The bytes of one answer buffer of wasm-direct-http (its `CHUNK_SIZE`,
/// consts.rs:8): a file of up to this size answers through the buffered
/// answer, and a larger one splices, more than one TCP segment of the widest
/// link (65,483 bytes on loopback), so its last bytes leave on the
/// acknowledgement of the first.
pub(super) const BUFFER: u64 = 1 << 16;

/// The header that names the media type of an answered file (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The segments that name the directory itself and its parent (RFC 3986
/// clause 3.3).
pub(super) const DOT_SEGMENTS: [&str; 2] = [".", ".."];

/// The byte that ends every file name of the system.
pub(super) const NUL: char = '\0';

/// The separators of the segments of a path on every system.
pub(super) const SEPARATORS: [char; 2] = ['/', '\\'];
