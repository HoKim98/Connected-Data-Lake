//! The completion of one command of the file command set over WebSocket.

mod consts;

use alloc::vec::Vec;

use wasm_direct_core::{
    error::{ErrorKind, bail},
    primitive::SplitPrimitive,
    result::Result,
    sys::device::nvme::cqueue::Entry,
    zerocopy::{FromBytes, IntoBytes, TryFromBytes, transmute},
};

use self::consts::{CODE, SUCCESS, TYPE, VENDOR};

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘
// 작동되는지 검증해야 하며"
/// The completion of one command of the file command set over WebSocket: the
/// NVMe completion queue entry of wasm-direct-core and the bytes that follow
/// it in one binary message, the data the command answers (the bytes of a
/// read, the entries of a listing, the attributes of a stat).
///
/// The entry answers the identifier of its command, a value of the command in
/// Dword 0 (the bytes of a write), and its Status Field: zero for a command
/// that completed successfully, else the Status Code Type Vendor Specific with
/// the byte of the `ErrorKind` of wasm-direct-core as its Status Code.
pub struct Completion<'a> {
    entry: Entry,
    data: &'a [u8],
}

impl<'a> Completion<'a> {
    /// Writes the completion of the command `cid` that completed successfully
    /// with `value` in Dword 0 and `data` after the entry.
    pub fn new(cid: u16, value: u32, data: &'a [u8]) -> Self {
        let entry = Entry {
            command_specific: value,
            cid,
            ..Entry::default()
        };
        Self { entry, data }
    }

    /// Writes the completion of the command `cid` that failed with `kind`.
    pub fn fault(cid: u16, kind: ErrorKind) -> Self {
        let code: u8 = transmute!(kind);
        let entry = Entry {
            cid,
            status: Self::field(code),
            ..Entry::default()
        };
        Self { entry, data: &[] }
    }

    /// Reads the completion of one binary message; a message shorter than the
    /// entry answers `InvalidData`.
    pub fn decode(message: &'a [u8]) -> Result<Self> {
        let Ok((entry, data)) = Entry::read_from_prefix(message) else {
            bail!(InvalidData, "completion of {} bytes", message.len());
        };
        Ok(Self { entry, data })
    }

    /// Appends the binary message of the completion to `message`: the entry
    /// and the data.
    pub fn encode(&self, message: &mut Vec<u8>) {
        message.extend_from_slice(self.entry.as_bytes());
        message.extend_from_slice(self.data);
    }

    /// The identifier of the command the completion answers.
    pub const fn cid(&self) -> u16 {
        self.entry.cid
    }

    /// The data after the entry.
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The outcome of the command: `Ok` for a command that completed
    /// successfully, else the error of its `ErrorKind`; a Status Field of any
    /// other form answers `InvalidData`.
    pub fn status(&self) -> Result<()> {
        let status = self.entry.status;
        if status == SUCCESS {
            return Ok(());
        }
        let code = (status >> CODE).low_half();
        match ErrorKind::try_read_from_bytes(&[code]) {
            Ok(kind) if status == Self::field(code) => Err(kind.into()),
            _ => bail!(InvalidData, "status field {status:#06x}"),
        }
    }

    /// The value of the command in Dword 0.
    pub const fn value(&self) -> u32 {
        self.entry.command_specific
    }

    /// The Status Field of the Status Code Type Vendor Specific with `code` as
    /// its Status Code.
    fn field(code: u8) -> u16 {
        VENDOR << TYPE | u16::from(code) << CODE
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::{error::ErrorKind, zerocopy::TryFromBytes};

    use super::Completion;

    /// A completion takes the entry of 16 bytes with its value in Dword 0, the
    /// identifier at bytes 12 and 13 and a Status Field of zero, its data
    /// after it, and reads back to the same completion.
    #[test]
    fn messages_of_completions() {
        let completion = Completion::new(0xbeef, 4096, b"bytes of a read");
        let mut message = Vec::new();
        completion.encode(&mut message);
        assert_eq!(message.len(), 16 + 15);
        assert_eq!(message[..4], 4096_u32.to_le_bytes());
        assert_eq!(message[12..14], 0xbeef_u16.to_le_bytes());
        assert_eq!(message[14..16], [0, 0]);
        let decoded = Completion::decode(&message).unwrap();
        assert_eq!(decoded.cid(), 0xbeef);
        assert_eq!(decoded.value(), 4096);
        assert_eq!(decoded.data(), b"bytes of a read");
        assert!(decoded.status().is_ok());
    }

    /// Every `ErrorKind` of wasm-direct-core leaves as the Status Code under
    /// the Status Code Type Vendor Specific and reads back to its kind.
    #[test]
    fn faults_of_every_kind() {
        let mut kinds = 0;
        for code in u8::MIN..=u8::MAX {
            let Ok(kind) = ErrorKind::try_read_from_bytes(&[code]) else {
                continue;
            };
            let mut message = Vec::new();
            Completion::fault(7, kind).encode(&mut message);
            assert_eq!(message.len(), 16);
            let field = 0b111 << 9 | u16::from(code) << 1;
            assert_eq!(message[14..16], field.to_le_bytes());
            let decoded = Completion::decode(&message).unwrap();
            assert_eq!(decoded.cid(), 7);
            assert_eq!(*decoded.status().err().unwrap().kind(), kind);
            kinds += 1;
        }
        assert!(kinds > 1);
    }

    /// A message shorter than the entry answers `InvalidData`, and so does a
    /// Status Field of another type, with the Phase Tag, with a bit above the
    /// type or with a code outside the kinds.
    #[test]
    fn messages_out_of_form() {
        for message in [&[0; 15][..], &[][..]] {
            let fault = Completion::decode(message).err().unwrap();
            assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        }
        let mut message = Vec::new();
        Completion::fault(1, ErrorKind::NotFound).encode(&mut message);
        let field = u16::from_le_bytes([message[14], message[15]]);
        let generic = field & !(0b111 << 9);
        for status in
            [generic, field | 1, field | 1 << 15, 0b111 << 9 | 0xff << 1]
        {
            message[14..16].copy_from_slice(&status.to_le_bytes());
            let decoded = Completion::decode(&message).unwrap();
            let fault = decoded.status().err().unwrap();
            assert_eq!(*fault.kind(), ErrorKind::InvalidData, "{status:#06x}");
        }
    }
}
