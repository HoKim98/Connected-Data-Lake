/// The byte of a message in big-endian order.
pub(super) const BIG: u8 = b'B';

/// The kind of a method call.
pub(super) const CALL: u8 = 1;

/// The header field of the destination, a bus name.
pub(super) const DESTINATION: u8 = 6;

/// The kind of an error reply.
pub(super) const ERROR: u8 = 3;

/// The header field of the name of an error.
pub(super) const ERROR_NAME: u8 = 4;

/// The bytes of the fixed part of a header: endianness, kind, flags,
/// version, body length, serial and the length of the field array.
pub(super) const FIXED: usize = 16;

/// The header field of the interface.
pub(super) const INTERFACE: u8 = 2;

/// The byte of a message in little-endian order.
pub(super) const LITTLE: u8 = b'l';

/// The longest message the specification admits, 128 MiB.
pub(super) const LONGEST: usize = 134_217_728;

/// The header field of the member, a method or a signal.
pub(super) const MEMBER: u8 = 3;

/// The flag of a method call that expects no reply.
pub(super) const NO_REPLY: u8 = 1;

/// The type code of an object path.
pub(super) const OBJECT: u8 = b'o';

/// The header field of the object path.
pub(super) const PATH: u8 = 1;

/// The kind of a method return.
pub(super) const RETURN: u8 = 2;

/// The header field of the serial a reply answers.
pub(super) const REPLY_SERIAL: u8 = 5;

/// The header field of the sender, a unique bus name.
pub(super) const SENDER: u8 = 7;

/// The type code of a signature.
pub(super) const SIGNATURE: u8 = b'g';

/// The header field of the signature of the body.
pub(super) const SIGNATURE_FIELD: u8 = 8;

/// The type code of a string.
pub(super) const STRING: u8 = b's';

/// The alignment of a structure, a dictionary entry and the end of a
/// header.
pub(super) const STRUCTURE: usize = 8;

/// The type code of an unsigned 32-bit integer.
pub(super) const UINT32: u8 = b'u';

/// The major version of the protocol.
pub(super) const VERSION: u8 = 1;

/// The alignment of a 32-bit integer, a boolean and the length of a string
/// or an array.
pub(super) const WORD: usize = 4;
