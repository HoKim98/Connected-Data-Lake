//! The filesystem subsystem of the controller.

/// The bytes of one answer buffer of wasm-direct-http (its `CHUNK_SIZE`,
/// consts.rs:8): a file of up to this size answers through the buffered
/// answer, and a larger one splices, more than one TCP segment of the widest
/// link (65,483 bytes on loopback), so its last bytes leave on the
/// acknowledgement of the first.
pub(super) const BUFFER: u64 = 1 << 16;

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The names a directory lists for itself and for its parent.
pub(super) const DOTS: [&str; 2] = [".", ".."];

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_FILESYSTEM";

/// The switch of the subsystem, `--filesystem`.
pub(super) const ID: &str = "filesystem";

/// The media type of a listing (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The route of the bytes of a file on the local HTTP owner.
pub(super) const OPEN: &str = "^/v1/files/content$";

/// The route of the listing of a directory on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/files$";
