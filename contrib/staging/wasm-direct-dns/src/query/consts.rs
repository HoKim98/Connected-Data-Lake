//! One question of the domain name system for the IPv4 addresses of a name.

use core::ops::RangeInclusive;

/// The bytes of an IPv4 address in the data of a record of type `A`
/// (RFC 1035, 3.4.1).
pub(super) const ADDRESS: usize = 4;

/// The place of the answer count in the header (RFC 1035, 4.1.1).
pub(super) const ANSWERS: usize = 6;

/// The place of the response code in the header (RFC 1035, 4.1.1).
pub(super) const CODE: usize = 3;

/// The question count, one, and the zero answer, authority and additional
/// counts of a question (RFC 1035, 4.1.1).
pub(super) const COUNTS: [u8; 8] = [0, 1, 0, 0, 0, 0, 0, 0];

/// The dot between two labels of a name in its text form (RFC 1035, 2.3.1).
pub(super) const DOT: char = '.';

/// The type, class, time to live and data length of a resource record ahead
/// of its data (RFC 1035, 4.1.3).
pub(super) const FIXED: usize = 10;

/// The flags of a standard query with recursion desired (RFC 1035, 4.1.1).
pub(super) const FLAGS: [u8; 2] = [0x01, 0x00];

/// The header of a message (RFC 1035, 4.1.1).
pub(super) const HEADER: usize = 12;

/// The bytes of the identifier at the head of the header (RFC 1035, 4.1.1).
pub(super) const IDENTIFIER: usize = 2;

/// The lengths of a label, one byte to 63 (RFC 1035, 2.3.4).
pub(super) const LABEL: RangeInclusive<u8> = 1..=63;

/// The place of the data length in the fixed part of a record (RFC 1035,
/// 4.1.3).
pub(super) const LENGTH: usize = 8;

/// The longest name on the wire, its lengths and its root among them
/// (RFC 1035, 2.3.4).
pub(super) const NAME: usize = 255;

/// The response code of a name that stands absent (RFC 1035, 4.1.1).
pub(super) const NAME_ERROR: u8 = 3;

/// The response code of an answer (RFC 1035, 4.1.1).
pub(super) const NO_ERROR: u8 = 0;

/// One byte.
pub(super) const ONE: usize = 1;

/// The two top bits of a length byte that start a pointer of two bytes
/// (RFC 1035, 4.1.4).
pub(super) const POINTER: u8 = 0xc0;

/// The place of the question count in the header (RFC 1035, 4.1.1).
pub(super) const QUESTIONS: usize = 4;

/// The place of the bit that marks a response in the header (RFC 1035,
/// 4.1.1).
pub(super) const QR: usize = 2;

/// The bit that marks a response (RFC 1035, 4.1.1).
pub(super) const REPLY: u8 = 0x80;

/// The bits that hold the response code (RFC 1035, 4.1.1).
pub(super) const RESPONSE_CODE: u8 = 0x0f;

/// The length of the root, the empty label that ends a name (RFC 1035,
/// 3.1).
pub(super) const ROOT: u8 = 0;

/// The bytes of a question beyond its labels: the length of the first
/// label, the root, and the type and the class.
pub(super) const TAIL: usize = 6;

/// The type `A` and the class `IN` of a host address (RFC 1035, 3.2.2 and
/// 3.2.4).
pub(super) const TYPE_CLASS: [u8; 4] = [0, 1, 0, 1];
