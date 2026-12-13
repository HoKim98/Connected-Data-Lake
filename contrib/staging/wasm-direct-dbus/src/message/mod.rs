//! One message of the D-Bus wire protocol in either byte order: its header
//! fields and its body, written and read.

mod consts;

use alloc::{string::String, vec::Vec};

use wasm_direct_core::{error::bail, result::Result};

use self::consts::{
    BIG, CALL, DESTINATION, ERROR, ERROR_NAME, FIXED, INTERFACE, LITTLE,
    LONGEST, MEMBER, NO_REPLY, OBJECT, PATH, REPLY_SERIAL, RETURN, SENDER,
    SIGNATURE, SIGNATURE_FIELD, STRING, STRUCTURE, UINT32, VERSION, WORD,
};

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
// 가능하고, 예외는 없다."
/// One message of the D-Bus wire protocol (the D-Bus Specification, Message
/// Protocol) in the byte order its first byte names, little-endian for each
/// message made here: a method call, a method return or an error with its
/// header fields, and its body, written through the methods of each type
/// code and read from its start in order, each word in that one order.
pub struct Message {
    endian: u8,
    kind: u8,
    flags: u8,
    serial: u32,
    reply: u32,
    path: String,
    interface: String,
    member: String,
    error: String,
    destination: String,
    sender: String,
    signature: String,
    body: Vec<u8>,
    at: usize,
}

impl Message {
    /// A method call of `member` of `interface` on the object `path` of the
    /// bus name `destination`, its body of `signature` written next.
    pub fn call(
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
    ) -> Self {
        let mut message = Self::new(CALL, signature);
        message.destination = String::from(destination);
        message.path = String::from(path);
        message.interface = String::from(interface);
        message.member = String::from(member);
        message
    }

    /// The method return to this call, its body of `signature` written next.
    pub fn reply(&self, signature: &str) -> Self {
        let mut message = Self::new(RETURN, signature);
        message.reply = self.serial;
        message.destination.clone_from(&self.sender);
        message
    }

    /// The error reply `name` to this call.
    pub fn error(&self, name: &str) -> Self {
        let mut message = Self::new(ERROR, "");
        message.reply = self.serial;
        message.destination.clone_from(&self.sender);
        message.error = String::from(name);
        message
    }

    fn new(kind: u8, signature: &str) -> Self {
        Self {
            endian: LITTLE,
            kind,
            flags: 0,
            serial: 0,
            reply: 0,
            path: String::new(),
            interface: String::new(),
            member: String::new(),
            error: String::new(),
            destination: String::new(),
            sender: String::new(),
            signature: String::from(signature),
            body: Vec::new(),
            at: 0,
        }
    }

    /// Whether the message is a method call that expects a reply.
    pub const fn expects_reply(&self) -> bool {
        self.kind == CALL && self.flags & NO_REPLY == 0
    }

    /// The name of the error of an error reply, empty for every other
    /// message.
    pub fn error_name(&self) -> &str {
        &self.error
    }

    /// The interface of a method call or a signal.
    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// The member of a method call or a signal.
    pub fn member(&self) -> &str {
        &self.member
    }

    /// The object path of a method call or a signal.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The serial of the call a reply answers, 0 for every other message.
    pub const fn reply_serial(&self) -> u32 {
        self.reply
    }

    /// The unique bus name of the sender.
    pub fn sender(&self) -> &str {
        &self.sender
    }

    /// Writes a byte, type code `y`.
    pub fn byte(&mut self, value: u8) -> &mut Self {
        self.body.push(value);
        self
    }

    /// Writes a boolean, type code `b`.
    pub fn boolean(&mut self, value: bool) -> &mut Self {
        self.uint32(value.into())
    }

    /// Writes a signed 32-bit integer, type code `i`.
    pub fn int32(&mut self, value: i32) -> &mut Self {
        self.uint32(value.cast_unsigned())
    }

    /// Writes an unsigned 32-bit integer, type code `u`.
    pub fn uint32(&mut self, value: u32) -> &mut Self {
        word(&mut self.body, value, self.endian);
        self
    }

    /// Writes a string or an object path, type codes `s` and `o`.
    pub fn string(&mut self, value: &str) -> &mut Self {
        string(&mut self.body, value, self.endian);
        self
    }

    /// Writes a signature, type code `g`, the head of a variant `v`
    /// included: the value of that signature follows it.
    pub fn signature(&mut self, value: &str) -> &mut Self {
        signature(&mut self.body, value);
        self
    }

    /// Starts a structure or a dictionary entry, type codes `(` and `{`.
    pub fn structure(&mut self) -> &mut Self {
        pad(&mut self.body, STRUCTURE);
        self
    }

    /// Writes an array, type code `a`, whose elements of alignment `align`
    /// `items` writes.
    pub fn array(
        &mut self,
        align: usize,
        items: impl FnOnce(&mut Self),
    ) -> &mut Self {
        word(&mut self.body, 0, self.endian);
        let at = self.body.len().saturating_sub(WORD);
        pad(&mut self.body, align);
        let start = self.body.len();
        items(self);
        let length = self.body.len().saturating_sub(start);
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        if let Some(slot) = self.body.get_mut(at..start) {
            slot.iter_mut()
                .zip(order(length, self.endian))
                .for_each(|(slot, byte)| *slot = byte);
        }
        self
    }

    /// Reads the next signed 32-bit integer of the body.
    pub fn read_int32(&mut self) -> Result<i32> {
        self.read_uint32().map(u32::cast_signed)
    }

    /// Reads the next unsigned 32-bit integer of the body.
    pub fn read_uint32(&mut self) -> Result<u32> {
        read_word(&self.body, &mut self.at, self.endian)
    }

    /// Reads the signature of a variant and its string value.
    pub fn read_string_variant(&mut self) -> Result<String> {
        if read_signature(&self.body, &mut self.at)? != "s" {
            bail!(InvalidData, "a variant without a string");
        }
        self.read_string()
    }

    /// Reads an array whose elements are D-Bus structures.
    pub fn read_structures<T>(
        &mut self,
        mut read: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>> {
        let length = self.read_uint32()? as usize;
        let start = self.at.next_multiple_of(STRUCTURE);
        let end = start.saturating_add(length);
        if end > self.body.len() {
            bail!(InvalidData, "an array cut at {start}");
        }
        self.at = start;
        let mut items = Vec::new();
        while self.at < end {
            let start = self.at.next_multiple_of(STRUCTURE);
            self.at = start;
            let item = read(self)?;
            if self.at <= start || self.at > end {
                bail!(InvalidData, "an invalid array structure at {start}");
            }
            items.push(item);
        }
        Ok(items)
    }

    /// Reads the next string or object path of the body.
    pub fn read_string(&mut self) -> Result<String> {
        read_string(&self.body, &mut self.at, self.endian)
    }

    /// The bytes of the message under `serial`.
    pub fn bytes(&self, serial: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(FIXED + self.body.len());
        bytes.extend_from_slice(&[self.endian, self.kind, self.flags, VERSION]);
        let length = u32::try_from(self.body.len()).unwrap_or(u32::MAX);
        word(&mut bytes, length, self.endian);
        word(&mut bytes, serial, self.endian);
        word(&mut bytes, 0, self.endian);
        let fields = [
            (PATH, OBJECT, &self.path),
            (INTERFACE, STRING, &self.interface),
            (MEMBER, STRING, &self.member),
            (ERROR_NAME, STRING, &self.error),
            (DESTINATION, STRING, &self.destination),
            (SIGNATURE_FIELD, SIGNATURE, &self.signature),
        ];
        for (code, kind, value) in fields {
            if value.is_empty() {
                continue;
            }
            field(&mut bytes, code, kind);
            match kind {
                SIGNATURE => signature(&mut bytes, value),
                _ => string(&mut bytes, value, self.endian),
            }
        }
        if self.reply != 0 {
            field(&mut bytes, REPLY_SERIAL, UINT32);
            word(&mut bytes, self.reply, self.endian);
        }
        let length = bytes.len().saturating_sub(FIXED);
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        if let Some(slot) = bytes.get_mut(FIXED - WORD..FIXED) {
            slot.iter_mut()
                .zip(order(length, self.endian))
                .for_each(|(slot, byte)| *slot = byte);
        }
        pad(&mut bytes, STRUCTURE);
        bytes.extend_from_slice(&self.body);
        bytes
    }

    /// Reads the first message of `bytes` with the count of its bytes, or
    /// `None` while `bytes` holds less than one message; a byte order other
    /// than `l` and `B`, a length beyond the longest message or a header out
    /// of form answers `InvalidData`.
    pub fn parse(bytes: &[u8]) -> Result<Option<(Self, usize)>> {
        let Some(&[endian, kind, flags, _]) = bytes.get(..WORD) else {
            return Ok(None);
        };
        if bytes.len() < FIXED {
            return Ok(None);
        }
        if endian != LITTLE && endian != BIG {
            bail!(InvalidData, "a message of byte order {endian}");
        }
        let mut at = WORD;
        let body = read_word(bytes, &mut at, endian)?;
        let body = body.try_into().unwrap_or(LONGEST);
        let serial = read_word(bytes, &mut at, endian)?;
        let fields = read_word(bytes, &mut at, endian)?;
        let fields = fields.try_into().unwrap_or(LONGEST);
        let end = FIXED.saturating_add(fields);
        let start = end.next_multiple_of(STRUCTURE);
        let length = start.saturating_add(body);
        if length > LONGEST {
            bail!(InvalidData, "a message of {length} bytes");
        }
        let Some(body) = bytes.get(start..length) else {
            return Ok(None);
        };
        let mut message = Self::new(kind, "");
        message.endian = endian;
        message.flags = flags;
        message.serial = serial;
        while at < end {
            at = at.next_multiple_of(STRUCTURE);
            let code = read_byte(bytes, &mut at)?;
            let kind = read_signature(bytes, &mut at)?;
            match (code, kind.as_bytes()) {
                (REPLY_SERIAL, [UINT32]) => {
                    message.reply = read_word(bytes, &mut at, endian)?;
                }
                (_, [UINT32]) => {
                    read_word(bytes, &mut at, endian)?;
                }
                (SIGNATURE_FIELD, [SIGNATURE]) => {
                    message.signature = read_signature(bytes, &mut at)?;
                }
                (_, [OBJECT | STRING]) => {
                    let value = read_string(bytes, &mut at, endian)?;
                    match code {
                        PATH => message.path = value,
                        INTERFACE => message.interface = value,
                        MEMBER => message.member = value,
                        ERROR_NAME => message.error = value,
                        DESTINATION => message.destination = value,
                        SENDER => message.sender = value,
                        _ => {}
                    }
                }
                _ => bail!(InvalidData, "a header field {code} of {kind}"),
            }
        }
        message.body = Vec::from(body);
        Ok(Some((message, length)))
    }
}

/// Pads `bytes` with zero bytes to a multiple of `align`.
fn pad(bytes: &mut Vec<u8>, align: usize) {
    bytes.resize(bytes.len().next_multiple_of(align), 0);
}

/// Writes the head of the header field `code` whose value has the type
/// `kind`.
fn field(bytes: &mut Vec<u8>, code: u8, kind: u8) {
    pad(bytes, STRUCTURE);
    bytes.extend_from_slice(&[code, 1, kind, 0]);
}

/// The four bytes of `value` in the byte order `endian`.
const fn order(value: u32, endian: u8) -> [u8; WORD] {
    match endian {
        BIG => value.to_be_bytes(),
        _ => value.to_le_bytes(),
    }
}

/// Writes `value` in the byte order `endian` aligned to its four bytes.
fn word(bytes: &mut Vec<u8>, value: u32, endian: u8) {
    pad(bytes, WORD);
    bytes.extend_from_slice(&order(value, endian));
}

/// Writes `value` with its length in the byte order `endian` and its NUL.
fn string(bytes: &mut Vec<u8>, value: &str, endian: u8) {
    let length = u32::try_from(value.len()).unwrap_or(u32::MAX);
    word(bytes, length, endian);
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
}

/// Writes the signature `value` with its one-byte length and its NUL.
fn signature(bytes: &mut Vec<u8>, value: &str) {
    bytes.push(u8::try_from(value.len()).unwrap_or(u8::MAX));
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
}

/// Reads the byte at `at`.
fn read_byte(bytes: &[u8], at: &mut usize) -> Result<u8> {
    let Some(&byte) = bytes.get(*at) else {
        bail!(InvalidData, "a message cut at {at}");
    };
    *at = at.saturating_add(1);
    Ok(byte)
}

/// Reads the 32-bit word in the byte order `endian` aligned at or past `at`.
fn read_word(bytes: &[u8], at: &mut usize, endian: u8) -> Result<u32> {
    let start = at.next_multiple_of(WORD);
    let end = start.saturating_add(WORD);
    let Some(Ok(word)) = bytes.get(start..end).map(<[u8; WORD]>::try_from)
    else {
        bail!(InvalidData, "a message cut at {start}");
    };
    *at = end;
    Ok(match endian {
        BIG => u32::from_be_bytes(word),
        _ => u32::from_le_bytes(word),
    })
}

/// Reads `length` bytes of UTF-8 at `at` and the NUL past them.
fn read_text(bytes: &[u8], at: &mut usize, length: usize) -> Result<String> {
    let end = at.saturating_add(length);
    let Some(text) = bytes.get(*at..end) else {
        bail!(InvalidData, "a message cut at {at}");
    };
    let Ok(text) = core::str::from_utf8(text) else {
        bail!(InvalidData, "a string out of UTF-8 at {at}");
    };
    if bytes.get(end) != Some(&0) {
        bail!(InvalidData, "a string without its NUL at {end}");
    }
    *at = end.saturating_add(1);
    Ok(String::from(text))
}

/// Reads the string or object path aligned at or past `at`, its length in
/// the byte order `endian`.
fn read_string(bytes: &[u8], at: &mut usize, endian: u8) -> Result<String> {
    let length = read_word(bytes, at, endian)?;
    let length = length.try_into().unwrap_or(LONGEST);
    read_text(bytes, at, length)
}

/// Reads the signature at `at`.
fn read_signature(bytes: &[u8], at: &mut usize) -> Result<String> {
    let length = read_byte(bytes, at)?.into();
    read_text(bytes, at, length)
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::error::ErrorKind;

    use super::*;

    #[test]
    fn user_array_advances_by_aligned_structures() {
        let call = Message::call("a.b", "/a", "a.b.C", "ListUsers", "");
        let mut reply = call.reply("a(uso)v");
        reply.array(STRUCTURE, |users| {
            users.structure().uint32(1).string("a").string("/one");
            users.structure().uint32(2).string("other").string("/two");
        });
        reply.signature("s").string("/runtime");
        let read = |reply: &mut Message| {
            let id = reply.read_uint32()?;
            reply.read_string()?;
            Ok((id, reply.read_string()?))
        };
        assert_eq!(
            reply.read_structures(read).unwrap(),
            [(1, String::from("/one")), (2, String::from("/two"))]
        );
        assert_eq!(reply.read_string_variant().unwrap(), "/runtime");

        reply.at = 0;
        reply.body[..WORD].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            *reply.read_structures(read).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    /// A call of a dictionary of variants reads back with every header
    /// field it wrote, a reply and an error name the serial of their call,
    /// a message cut anywhere reads as `None`, the same call in big-endian
    /// order reads back with its body, and a byte order other than `l` and
    /// `B` or a length past the longest message answers `InvalidData`.
    #[test]
    fn messages_read_back() {
        let mut call = Message::call("a.b", "/a", "a.b.C", "D", "sa{sv}");
        call.string("x").array(STRUCTURE, |entries| {
            entries.structure().string("k").signature("i").int32(-2);
        });
        let bytes = call.bytes(7);
        for cut in 0..bytes.len() {
            assert!(Message::parse(&bytes[..cut]).unwrap().is_none());
        }
        let (mut read, used) = Message::parse(&bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(
            (read.path(), read.interface(), read.member()),
            ("/a", "a.b.C", "D")
        );
        assert_eq!(
            (read.destination.as_str(), read.signature.as_str()),
            ("a.b", "sa{sv}")
        );
        assert!(read.expects_reply());
        assert_eq!(read.read_string().unwrap(), "x");
        assert_eq!(read.read_int32().unwrap(), 16);
        read.at = read.at.next_multiple_of(STRUCTURE);
        assert_eq!(read.read_string().unwrap(), "k");
        read.sender = String::from(":1.5");
        let (reply, _) =
            Message::parse(&read.reply("").bytes(8)).unwrap().unwrap();
        assert_eq!((reply.reply_serial(), reply.error_name()), (7, ""));
        assert_eq!(reply.destination, ":1.5");
        let (error, _) = Message::parse(&read.error("a.E").bytes(9))
            .unwrap()
            .unwrap();
        assert_eq!((error.reply_serial(), error.error_name()), (7, "a.E"));
        assert!(!error.expects_reply());
        let mut big = Message::call("a.b", "/a", "a.b.C", "D", "sa{sv}");
        big.endian = BIG;
        big.string("x").array(STRUCTURE, |entries| {
            entries.structure().string("k").signature("i").int32(-2);
        });
        let big = big.bytes(7);
        assert_eq!(big.len(), bytes.len());
        let (mut read, used) = Message::parse(&big).unwrap().unwrap();
        assert_eq!(
            (used, read.member(), read.reply_serial()),
            (big.len(), "D", 0)
        );
        assert_eq!(read.read_string().unwrap(), "x");
        assert_eq!(read.read_int32().unwrap(), 16);
        read.at = read.at.next_multiple_of(STRUCTURE);
        assert_eq!(read.read_string().unwrap(), "k");
        assert_eq!(read.body.last(), Some(&0xFE));
        let mut other = bytes.clone();
        other[0] = b'b';
        let other = Message::parse(&other).err().unwrap();
        assert_eq!(*other.kind(), ErrorKind::InvalidData);
        let mut long = bytes;
        long[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let long = Message::parse(&long).err().unwrap();
        assert_eq!(*long.kind(), ErrorKind::InvalidData);
    }
}
