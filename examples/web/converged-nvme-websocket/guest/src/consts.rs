//! Every constant this crate defines.

/// The GUID RFC 6455 appends to a WebSocket handshake key.
pub(crate) const WEBSOCKET_GUID: &[u8] =
    b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Constants of the CNV1 protocol.
pub(crate) mod protocol {
    /// Status of a request whose identifier repeats or goes backwards.
    pub const BAD_ID: u8 = 5;

    /// Operation that flushes the namespace.
    pub const FLUSH: u8 = 0;

    /// Bytes of one CNV1 header.
    pub const HEADER: usize = 32;

    /// Status of a malformed request.
    pub const INVALID: u8 = 1;

    /// Status of a request the backend fails to execute.
    pub const IO_ERROR: u8 = 4;

    /// Largest payload of one request.
    pub const MAX_DATA: usize = 1024 * 1024;

    /// Largest message: a header and its largest payload.
    pub const MAX_MESSAGE: usize = HEADER + MAX_DATA;

    /// Status of a completed request.
    pub const OK: u8 = 0;

    /// Status of a request outside the namespace.
    pub const RANGE: u8 = 2;

    /// Operation that reads blocks.
    pub const READ: u8 = 2;

    /// Status of a write or flush on a read-only namespace.
    pub const READ_ONLY: u8 = 3;

    /// Operation that writes blocks.
    pub const WRITE: u8 = 1;
}
