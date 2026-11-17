/// The opcode of a binary frame.
pub(super) const BINARY: u8 = 0x2;

/// The opcode of a closing frame.
pub(super) const CLOSE: u8 = 0x8;

/// The end of each line of the opening handshake.
pub(super) const CRLF: &str = "\r\n";

/// The end of the head of the server answer to the opening handshake.
pub(super) const END: &[u8] = b"\r\n\r\n";

/// Bit 07 of the first byte of a frame: the final frame of a message.
pub(super) const FINAL: u8 = 0x80;

/// The method of the opening handshake ahead of its path.
pub(super) const GET: &str = "GET ";

/// The size of the two head bytes of a frame.
pub(super) const HEAD: usize = 2;

/// Bits 06:00 of the second byte of a frame: the payload length, or the form
/// of its extended length.
pub(super) const LENGTH: u8 = 0x7f;

/// The size of the masking key of a client frame.
pub(super) const MASK: usize = 4;

/// Bit 07 of the second byte of a frame: a masked payload.
pub(super) const MASKED: u8 = 0x80;

/// The random bytes of the nonce of the opening handshake (RFC 6455 clause
/// 4.1), whose standard base64 text is the value of `Sec-WebSocket-Key`.
pub(super) const NONCE: usize = 16;

/// Bits 03:00 of the first byte of a frame: the opcode.
pub(super) const OPCODE: u8 = 0x0f;

/// The opcode of a ping frame.
pub(super) const PING: u8 = 0x9;

/// The opcode of a pong frame.
pub(super) const PONG: u8 = 0xa;

/// The separator between the name and the value of a header line.
pub(super) const SEPARATOR: &str = ": ";

/// The payload length field of a 16-bit extended length. A shorter payload
/// holds its length in the field itself.
pub(super) const SIXTEEN: u8 = 126;

/// The payload length field of a 64-bit extended length.
pub(super) const SIXTY_FOUR: u8 = 127;

/// The start of the server answer that switches the connection to WebSocket.
pub(super) const SWITCHING: &[u8] = b"HTTP/1.1 101";

/// The opcode of a text frame.
pub(super) const TEXT: u8 = 0x1;

/// The lines of the opening handshake between the host and the nonce.
pub(super) const UPGRADE: &str = "\r\nUpgrade: websocket\r\nConnection: Upgrade\
    \r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ";

/// The version of the opening handshake ahead of the host.
pub(super) const VERSION: &str = " HTTP/1.1\r\nHost: ";
