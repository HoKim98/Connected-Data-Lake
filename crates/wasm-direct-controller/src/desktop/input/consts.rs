//! The input of the remote desktop.

/// The name of the authorization of the X protocol that an entry of an
/// Xauthority file carries as its cookie (X Window System Protocol, chapter
/// 8; `xauth(1)`).
pub(super) const AUTHORIZATION: &[u8] = b"MIT-MAGIC-COOKIE-1";

/// The message of a viewer for a button of the pointer: the button of the X
/// protocol, then 1 for its press or 0 for its release.
pub(super) const BUTTON: u8 = 1;

/// The type of a `FakeInput` request for the press of a button, the code of
/// the `ButtonPress` event (X Window System Protocol, appendix B).
pub(super) const BUTTON_PRESS: u8 = 4;

/// The type of a `FakeInput` request for the release of a button, the code
/// of the `ButtonRelease` event.
pub(super) const BUTTON_RELEASE: u8 = 5;

/// The display of the X protocol after its last colon, its screen after a
/// dot.
pub(super) const COLON: char = ':';

/// The screen of a display after its number.
pub(super) const DOT: char = '.';

/// The minor opcode of the `FakeInput` request of the XTEST extension and
/// its length in units of four bytes (XTEST Extension Protocol, version 2.2).
pub(super) const FAKE_INPUT: [u8; 3] = [2, 9, 0];

/// The fields of one entry of an Xauthority file after its family: the
/// address, the display number, the name and the data.
pub(super) const FIELDS: usize = 4;

/// The bytes of one pixmap format in the answer of the connection setup.
pub(super) const FORMAT: usize = 8;

/// The message of a viewer for a key: the code of the Linux input subsystem
/// of the key (`input-event-codes.h`), then 1 for its press or 0 for its
/// release.
pub(super) const KEY: u8 = 2;

/// The key code of the X server for the code of the Linux input subsystem of
/// a key: that code plus 8, as the evdev and libinput drivers of X.Org
/// number the keys.
pub(super) const KEYCODE: u8 = 8;

/// The type of a `FakeInput` request for the press of a key, the code of the
/// `KeyPress` event.
pub(super) const KEY_PRESS: u8 = 2;

/// The type of a `FakeInput` request for the release of a key, the code of
/// the `KeyRelease` event.
pub(super) const KEY_RELEASE: u8 = 3;

/// The type of a `FakeInput` request for a motion of the pointer to an
/// absolute position on the root window, the code of the `MotionNotify`
/// event.
pub(super) const MOTION: u8 = 6;

/// The message of a viewer for the pointer: its position on the picture,
/// two bytes of the column and two bytes of the row, most significant
/// first.
pub(super) const POINTER: u8 = 0;

/// The `QueryExtension` request for the XTEST extension: opcode 98, a length
/// of four units, the name of five bytes padded to eight.
pub(super) const QUERY: [u8; 16] = [
    98, 0, 4, 0, 5, 0, 0, 0, b'X', b'T', b'E', b'S', b'T', 0, 0, 0,
];

/// The bytes of the answer of `QueryExtension`, whose ninth byte tells the
/// presence of the extension and whose tenth names its major opcode.
pub(super) const REPLY: usize = 32;

/// The bytes of one `FakeInput` request, nine units of four bytes.
pub(super) const REQUEST: usize = 36;

/// The bytes of the head of the answer of the connection setup, whose first
/// byte tells its success and whose last two count the four-byte units that
/// follow.
pub(super) const SETUP: usize = 8;

/// The opening of the connection setup: the byte order with the least
/// significant byte first, an unused byte, the major version 11 and the
/// minor version 0 of the protocol.
pub(super) const SETUP_OPENING: [u8; 6] = [b'l', 0, 11, 0, 0, 0];

/// The path of the socket of a local X display, its number appended.
pub(super) const SOCKET: &str = "/tmp/.X11-unix/X";

/// The first byte of an answer of the connection setup that admits the
/// connection, and of a reply.
pub(super) const SUCCESS: u8 = 1;

/// The unit of the lengths of the X protocol.
pub(super) const UNIT: usize = 4;

/// The offset of the vendor string in the answer of the connection setup
/// after its head, preceded by its length at `VENDOR_LENGTH` and by the
/// count of the pixmap formats at `VENDOR_FORMATS`.
pub(super) const VENDOR: usize = 32;

/// The offset of the count of the pixmap formats in the answer of the
/// connection setup after its head.
pub(super) const VENDOR_FORMATS: usize = 21;

/// The offset of the length of the vendor string in the answer of the
/// connection setup after its head.
pub(super) const VENDOR_LENGTH: usize = 16;
