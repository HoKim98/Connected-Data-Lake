//! The link of a mount driver to a controller.

/// The opcode of a binary frame (RFC 6455 clause 5.2, `%x2`).
pub(super) const BINARY: u8 = 0x2;

/// The most bytes of one eDMA read of an answer: the answer of the largest
/// read a drive hands (`MAX_PAGES` pages of 4,096 bytes, the `MAX_WRITE` of
/// the fuse mod) behind the 16 bytes of its completion queue entry, so the
/// answer of one read of a drive takes one read.
pub(super) const CHUNK: u64 = 1_048_592;

/// The opcode of a closing frame (RFC 6455 clause 5.5.1, `%x8`).
pub(super) const CLOSE: u8 = 0x8;

/// The bytes of the closing frame a controller answers: the one
/// `WebSocketHandle::close` of wasm-direct-http sends (`server.rs:758`).
pub(super) const CLOSING: u64 = 2;

/// The bytes of the completion queue entry that ends each answer, the 16
/// bytes of a Completion Queue Entry of the NVM Express Base Specification.
pub(super) const ENTRY: usize = 16;

/// The first byte of a final binary frame (RFC 6455 clause 5.2: FIN and the
/// opcode `%x2`).
pub(super) const FINAL_BINARY: u8 = 0x82;

/// The method of the request line of an opening handshake, before its route
/// (RFC 6455 clause 4.1).
pub(super) const GET: &[u8] = b"GET ";

/// The opening handshake of a link after its route (RFC 6455 clause 4.1 with
/// the key of its clause 1.3): the client of wasm-direct-http names
/// `Keep-Alive` and its wire form `close` in `connection` ahead of any header
/// of the caller (`client.rs:105-109`, `wire.rs:48-66`), so the link writes
/// the head itself.
pub(super) const HANDSHAKE: &[u8] = b" HTTP/1.1\r\n\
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

/// The route of a mount, FS-over-WebSocket.
pub(super) const MOUNT: &str = "/v1/mount";

/// The last bytes of a splice into the link that leave through the eDMA
/// `send_exact` behind it, which pushes the last segment of the splice that
/// the `SPLICE_F_MORE` of each splice of wasm-direct-core holds back.
pub(super) const PUSH: usize = 16;

/// The first byte of a route in its origin form (RFC 9112 clause 3.2.1).
pub(super) const SLASH: char = '/';

/// The bytes that open the status line of every HTTP/1.1 answer (RFC 9112
/// clause 4: HTTP-version, SP and the three digits of status-code), so the
/// first read of a handshake answer names its status.
pub(super) const STATUS: usize = 12;

/// The offset `copy_piped` of wasm-direct-core takes for a socket, which
/// reads and writes at its stream position.
pub(super) const STREAM: i64 = -1;

/// The answer of the handshake by wasm-direct-http: 101 with the accept value
/// RFC 6455 clause 1.3 gives for its key.
pub(super) const UPGRADED: &[u8] = b"HTTP/1.1 101\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\n\
    Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

cfg_select! {
    target_os = "linux" => {
        /// The level IPPROTO_TCP and the option TCP_NODELAY of tcp(7), and
        /// the value that turns it on.
        pub(super) const NO_DELAY: [i32; 3] = [6, 1, 1];
    }
    _ => {}
}
