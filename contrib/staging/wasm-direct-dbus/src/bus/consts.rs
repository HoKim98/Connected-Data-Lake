/// The separator of the addresses of one bus, tried in their order.
pub(super) const ADDRESSES: char = ';';

/// The authentication of the connection through the credentials of its
/// socket: the NUL byte, the mechanism `EXTERNAL` with no initial response
/// and the empty answer to the empty challenge of the bus.
pub(super) const AUTH: &[u8] = b"\0AUTH EXTERNAL\r\nDATA\r\n";

/// The line that ends the authentication and starts the messages.
pub(super) const BEGIN: &[u8] = b"BEGIN\r\n";

/// The bus name and the interface of the message bus itself.
pub(super) const BUS: &str = "org.freedesktop.DBus";

/// The object path of the message bus itself.
pub(super) const BUS_PATH: &str = "/org/freedesktop/DBus";

/// The bytes one eDMA read of the connection takes at most.
pub(super) const CHUNK: u64 = 4_096;

/// The head of the line of the empty challenge of the bus.
pub(super) const DATA: &[u8] = b"DATA";

/// The hex digits of one escaped byte of a bus address value.
pub(super) const DIGITS: usize = 2;

/// The head of an escaped byte of a bus address value.
pub(super) const ESCAPE: char = '%';

/// The method of the message bus that names the connection.
pub(super) const HELLO: &str = "Hello";

/// The radix of the digits of an escaped byte.
pub(super) const HEX: u32 = 16;

/// The key of the path of a socket in a bus address.
pub(super) const KEY: &str = "path=";

/// The end of a line of the authentication.
pub(super) const LINE: &[u8] = b"\r\n";

/// The head of the line that accepts the authentication.
pub(super) const OK: &[u8] = b"OK ";

/// The separator of the key and value pairs of a bus address.
pub(super) const PAIRS: char = ',';

/// The transport of a bus address over a unix socket.
pub(super) const UNIX: &str = "unix:";
