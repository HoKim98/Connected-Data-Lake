//! The link of a mount driver to a controller.

/// The opcode of a binary frame (RFC 6455 clause 5.2, `%x2`).
pub(super) const BINARY: u8 = 0x2;

/// The opcode of a closing frame (RFC 6455 clause 5.5.1, `%x8`).
pub(super) const CLOSE: u8 = 0x8;

/// The bytes of the closing frame a controller answers: the one
/// `WebSocketHandle::close` of wasm-direct-http sends (`server.rs:758`).
pub(super) const CLOSING: u64 = 2;

/// The first byte of a final binary frame (RFC 6455 clause 5.2: FIN and the
/// opcode `%x2`).
pub(super) const FINAL_BINARY: u8 = 0x82;

/// The opening handshake of a mount (RFC 6455 clause 4.1 with the key of its
/// clause 1.3): the client of wasm-direct-http names `Keep-Alive` and its wire
/// form `close` in `connection` ahead of any header of the caller
/// (`client.rs:105-109`, `wire.rs:48-66`), so the link writes the head itself.
pub(super) const HANDSHAKE: &[u8] = b"GET /v1/mount HTTP/1.1\r\n\
    Host: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";

/// The bits of the second byte of a frame that hold its length (RFC 6455
/// clause 5.2, Payload len).
pub(super) const LENGTH: u8 = 0x7F;

/// The length that names a 16-bit extended length (RFC 6455 clause 5.2).
pub(super) const LENGTH_16: u8 = 126;

/// The length that names a 64-bit extended length (RFC 6455 clause 5.2).
pub(super) const LENGTH_64: u8 = 127;

/// The answer of the handshake by wasm-direct-http: 101 with the accept value
/// RFC 6455 clause 1.3 gives for its key.
pub(super) const UPGRADED: &[u8] = b"HTTP/1.1 101\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\n\
    Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
