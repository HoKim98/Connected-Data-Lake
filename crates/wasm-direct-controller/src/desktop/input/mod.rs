//! The input of the remote desktop.

mod consts;

use alloc::{format, vec::Vec};

use wasm_direct_core::{
    builtins::socket,
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    fs,
    path::PathBuf,
    result::Result,
};

use self::consts::{
    AUTHORIZATION, BUTTON, BUTTON_PRESS, BUTTON_RELEASE, COLON, DOT,
    FAKE_INPUT, FIELDS, FORMAT, KEY, KEY_PRESS, KEY_RELEASE, KEYCODE, MOTION,
    POINTER, QUERY, REPLY, REQUEST, SETUP, SETUP_OPENING, SOCKET, SUCCESS,
    UNIT, VENDOR, VENDOR_FORMATS, VENDOR_LENGTH,
};
use super::monitor::Monitor;

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각
// 가능하게 한다."
/// The input of one viewer on the X display of this machine: one connection
/// of the X protocol (X Window System Protocol, X Version 11) to the local
/// display over the eDMA socket works of wasm-direct-core, which takes each
/// pointer, button and key message of the viewer as one `FakeInput` request
/// of the XTEST extension, so the server takes it as the input of its own
/// devices.
pub struct Input {
    socket: OwnedFd,
    opcode: u8,
    root: u32,
}

impl Input {
    /// Connects to the local X display `display` (`:<number>`, a screen
    /// after a dot left aside) with the cookie of that display in the
    /// Xauthority file `authority`, else with no authorization, and asks the
    /// major opcode of XTEST; a connection the server turns away answers
    /// `PermissionDenied`, a server without XTEST `Unsupported`, and every
    /// failure after the connect answers after the connection closes.
    pub async fn open(display: &str, authority: Option<&str>) -> Result<Self> {
        let number = display.rsplit(COLON).next().unwrap_or_default();
        let number = number.split(DOT).next().unwrap_or_default();
        let cookie = match authority {
            Some(path) => {
                let file = fs::read(&PathBuf::try_from(path)?).await?;
                cookie(&file, number.as_bytes())
            }
            None => Vec::new(),
        };
        let path = format!("{SOCKET}{number}");
        let socket = socket::connect_unix(&PathBuf::try_from(&*path)?).await?;
        match setup(socket.as_raw_fd(), &cookie).await {
            Ok((opcode, root)) => Ok(Self {
                socket,
                opcode,
                root,
            }),
            Err(error) => socket.close().await.and(Err(error)),
        }
    }

    /// Takes the message `message` of a viewer as one `FakeInput` request: a
    /// motion of the pointer to its position on the root window, the press
    /// or the release of a button, or the press or the release of a key; any
    /// other message answers `InvalidData`.
    pub async fn apply(
        &self,
        message: &[u8],
        monitor: Option<&Monitor>,
    ) -> Result<()> {
        let mut position = [0; 5];
        let message = match (monitor, message) {
            (Some(monitor), &[POINTER, x_high, x_low, y_high, y_low]) => {
                let (x, y) = Monitor::position(
                    Some(monitor),
                    [x_high, x_low],
                    [y_high, y_low],
                );
                let x = i16::try_from(x).map_err(|_| ErrorKind::InvalidData)?;
                let y = i16::try_from(y).map_err(|_| ErrorKind::InvalidData)?;
                position[0] = POINTER;
                position[1..3].copy_from_slice(&x.to_be_bytes());
                position[3..5].copy_from_slice(&y.to_be_bytes());
                &position
            }
            _ => message,
        };
        let request = request(self.opcode, self.root, message)?;
        socket::send_exact(&request[..], self.socket.as_raw_fd()).await
    }

    /// Closes the connection to the display.
    pub async fn close(self) -> Result<()> {
        self.socket.close().await
    }
}

/// The `FakeInput` request of the extension of the major opcode `opcode` for
/// the message `message` of a viewer on the root window `root`; button 0,
/// which the X protocol leaves without a button, and a key whose code plus 8
/// passes 255 answer `InvalidData`.
fn request(opcode: u8, root: u32, message: &[u8]) -> Result<[u8; REQUEST]> {
    let (kind, detail, [x_high, x_low], [y_high, y_low]) = match *message {
        [POINTER, x_high, x_low, y_high, y_low] => {
            (MOTION, 0, [x_high, x_low], [y_high, y_low])
        }
        [BUTTON, 0, _] => return Err(ErrorKind::InvalidData.into()),
        [BUTTON, button, 0] => (BUTTON_RELEASE, button, [0; 2], [0; 2]),
        [BUTTON, button, _] => (BUTTON_PRESS, button, [0; 2], [0; 2]),
        [KEY, code, pressed] => {
            let code = code.checked_add(KEYCODE);
            let code = code.ok_or(ErrorKind::InvalidData)?;
            let kind = if pressed == 0 { KEY_RELEASE } else { KEY_PRESS };
            (kind, code, [0; 2], [0; 2])
        }
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    let [minor, length, high] = FAKE_INPUT;
    let [r0, r1, r2, r3] = root.to_le_bytes();
    Ok([
        opcode, minor, length, high, kind, detail, 0, 0, 0, 0, 0, 0, r0, r1,
        r2, r3, 0, 0, 0, 0, 0, 0, 0, 0, x_low, x_high, y_low, y_high, 0, 0, 0,
        0, 0, 0, 0, 0,
    ])
}

/// The cookie of the display `number` in the Xauthority file `file`: the
/// data of its first entry of `MIT-MAGIC-COOKIE-1` for that display, each
/// entry a family of two bytes and `FIELDS` fields of a length of two bytes,
/// most significant first, and that many bytes; empty when no entry
/// matches or the file ends inside an entry.
fn cookie(mut file: &[u8], number: &[u8]) -> Vec<u8> {
    let mut fields = [&[][..]; FIELDS];
    while let [_, _, rest @ ..] = file {
        file = rest;
        for field in &mut fields {
            let [high, low, rest @ ..] = file else {
                return Vec::new();
            };
            let length = usize::from(u16::from_be_bytes([*high, *low]));
            let Some((value, rest)) = rest.split_at_checked(length) else {
                return Vec::new();
            };
            *field = value;
            file = rest;
        }
        let [_, display, name, data] = fields;
        if display == number && name == AUTHORIZATION {
            return Vec::from(data);
        }
    }
    Vec::new()
}

/// The connection setup on the connection `fd` with the cookie `cookie`, an
/// empty one sending no authorization, then the `QueryExtension` of XTEST:
/// the major opcode of XTEST and the root window of the first screen.
async fn setup(fd: RawFd, cookie: &[u8]) -> Result<(u8, u32)> {
    let name = if cookie.is_empty() {
        &[][..]
    } else {
        AUTHORIZATION
    };
    let header = SETUP_OPENING.len() + size_of::<[u16; 3]>();
    let mut buffer = Vec::with_capacity(
        header
            + name.len().next_multiple_of(UNIT)
            + cookie.len().next_multiple_of(UNIT),
    );
    buffer.extend(SETUP_OPENING);
    for field in [name, cookie] {
        let length = u16::try_from(field.len());
        let length = length.map_err(|_| ErrorKind::InvalidData)?;
        buffer.extend(length.to_le_bytes());
    }
    buffer.extend([0; 2]);
    for field in [name, cookie] {
        buffer.extend_from_slice(field);
        buffer.resize(buffer.len().next_multiple_of(UNIT), 0);
    }
    socket::send_exact(&buffer[..], fd).await?;
    let mut head = [0; SETUP];
    socket::recv_buf_exact(fd, &mut head).await?;
    let [status, _, _, _, _, _, low, high] = head;
    buffer.resize(usize::from(u16::from_le_bytes([low, high])) * UNIT, 0);
    socket::recv_buf_exact(fd, &mut buffer).await?;
    if status != SUCCESS {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let root = root(&buffer).ok_or(ErrorKind::InvalidData)?;
    socket::send_exact(&QUERY[..], fd).await?;
    let mut reply = [0; REPLY];
    socket::recv_buf_exact(fd, &mut reply).await?;
    match reply {
        [SUCCESS, _, _, _, _, _, _, _, 0, ..] => {
            Err(ErrorKind::Unsupported.into())
        }
        [SUCCESS, _, _, _, _, _, _, _, _, opcode, ..] => Ok((opcode, root)),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

/// The root window of the first screen in the answer `data` of the
/// connection setup after its head: the first four bytes of that screen,
/// after the vendor string padded to four bytes and the pixmap formats.
fn root(data: &[u8]) -> Option<u32> {
    let length = data.get(VENDOR_LENGTH..VENDOR_LENGTH + 2)?;
    let length = usize::from(u16::from_le_bytes(length.try_into().ok()?));
    let formats = usize::from(*data.get(VENDOR_FORMATS)?);
    let at = VENDOR + length.next_multiple_of(UNIT) + formats * FORMAT;
    let root = data.get(at..at + UNIT)?;
    Some(u32::from_le_bytes(root.try_into().ok()?))
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::error::ErrorKind;

    use super::{cookie, request, root};

    #[test]
    fn each_message_of_a_viewer_as_one_request() {
        let root = 0x1d5_u32.to_le_bytes();
        let motion = request(132, 0x1d5, &[0, 1, 0x2c, 0, 0xc8]).unwrap();
        assert_eq!(motion[..6], [132, 2, 9, 0, 6, 0]);
        assert_eq!(motion[12..16], root);
        assert_eq!(motion[24..28], [0x2c, 1, 0xc8, 0]);
        assert_eq!(motion.len(), 36);
        let pressed = request(132, 0x1d5, &[1, 3, 1]).unwrap();
        assert_eq!(pressed[4..6], [4, 3]);
        let released = request(132, 0x1d5, &[1, 3, 0]).unwrap();
        assert_eq!(released[4..6], [5, 3]);
        let key = request(132, 0x1d5, &[2, 30, 1]).unwrap();
        assert_eq!(key[4..6], [2, 38]);
        let key = request(132, 0x1d5, &[2, 30, 0]).unwrap();
        assert_eq!(key[4..6], [3, 38]);
        for message in [&[2, 250, 1][..], &[1, 0, 1], &[3, 0, 0], &[0, 1], &[]]
        {
            let error = request(132, 0x1d5, message).unwrap_err();
            assert_eq!(*error.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn the_cookie_of_a_display() {
        let entry = |number: &[u8], name: &[u8], data: &[u8]| {
            let mut entry = Vec::from([1, 0, 0, 4]);
            entry.extend(b"host");
            for field in [number, name, data] {
                entry.extend([0, u8::try_from(field.len()).unwrap()]);
                entry.extend(field);
            }
            entry
        };
        let mut file = entry(b"1", b"MIT-MAGIC-COOKIE-1", b"one");
        file.extend(entry(b"0", b"XDM-AUTHORIZATION-1", b"two"));
        file.extend(entry(b"0", b"MIT-MAGIC-COOKIE-1", b"three"));
        assert_eq!(cookie(&file, b"0"), b"three");
        assert_eq!(cookie(&file, b"1"), b"one");
        assert!(cookie(&file, b"2").is_empty());
        assert!(cookie(&file[..file.len() - 1], b"0").is_empty());
    }

    #[test]
    fn the_root_of_the_first_screen() {
        let mut data = Vec::from([0; 32]);
        data[16] = 5;
        data[21] = 2;
        data.extend(b"Xorg\0\0\0\0");
        data.extend([0; 16]);
        data.extend(0x1d5_u32.to_le_bytes());
        assert_eq!(root(&data), Some(0x1d5));
        assert_eq!(root(&data[..data.len() - 1]), None);
    }
}
